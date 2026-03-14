#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AirSentinel — Public WiFi Security Scanner for macOS
Detects threats, anomalies, and risks the moment you connect.
"""

import sys
import subprocess
import socket
import ssl
import json
import time
import os
import re
import hashlib
import threading
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Tuple, Any
from datetime import datetime
from pathlib import Path


# ── Dependency bootstrap ──────────────────────────────────────────────────────
def _ensure_rich():
    try:
        import rich  # noqa: F401
    except ImportError:
        print("[*] Installing rich…", flush=True)
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "rich", "--quiet"],
            check=True,
        )


_ensure_rich()

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.progress import (
    Progress,
    SpinnerColumn,
    TextColumn,
    BarColumn,
    TimeElapsedColumn,
)
from rich import box
from rich.rule import Rule
from rich.align import Align
from rich.markup import escape
from rich.columns import Columns

# ── Constants ─────────────────────────────────────────────────────────────────
VERSION = "1.0.0"

AIRPORT_PATHS = [
    # macOS ≤ 13 (Ventura and below)
    "/System/Library/PrivateFrameworks/Apple80211.framework"
    "/Versions/Current/Resources/airport",
    # Homebrew or manual installs
    "/usr/local/bin/airport",
]

KNOWN_GOOD_DNS   = ["8.8.8.8", "1.1.1.1"]
TEST_DOMAINS     = ["google.com", "apple.com", "cloudflare.com"]
CAPTIVE_URL      = "http://captive.apple.com/hotspot-detect.html"
CAPTIVE_MARKER   = "Success"
HISTORY_FILE     = Path.home() / ".airsentinel_history.json"

# Rogue / malicious DNS IPs (sample — extend as needed)
KNOWN_BAD_DNS: set = set()

# Gateway ports to probe:  port → (service-name, severity)
GATEWAY_PORTS: Dict[int, Tuple[str, str]] = {
    21:   ("FTP",      "HIGH"),
    23:   ("Telnet",   "CRITICAL"),
    80:   ("HTTP",     "LOW"),
    443:  ("HTTPS",    "INFO"),
    8080: ("HTTP-Alt", "MEDIUM"),
    8443: ("HTTPS-Alt","LOW"),
    7547: ("TR-069",   "HIGH"),
    5555: ("ADB",      "HIGH"),
    9090: ("Cockpit",  "MEDIUM"),
    2000: ("Cisco",    "MEDIUM"),
}

SEVERITY_ORDER  = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_COLOR  = {
    "CRITICAL": "bold red",
    "HIGH":     "red",
    "MEDIUM":   "yellow",
    "LOW":      "cyan",
    "INFO":     "blue",
}
SEVERITY_WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 5, "INFO": 0}
STATUS_ICON     = {"PASS": "✓", "FAIL": "✗", "WARN": "⚠", "INFO": "ℹ"}

console = Console()


# ── Data models ───────────────────────────────────────────────────────────────
@dataclass
class NetworkInfo:
    ssid:        str       = ""
    bssid:       str       = ""
    security:    str       = ""
    signal:      int       = 0
    noise:       int       = -95
    channel:     str       = ""
    tx_rate:     float     = 0.0
    interface:   str       = "en0"
    ip:          str       = ""
    gateway:     str       = ""
    gateway_mac: str       = ""
    dns_servers: List[str] = field(default_factory=list)
    connected:   bool      = False


@dataclass
class Finding:
    check:          str
    severity:       str   # CRITICAL · HIGH · MEDIUM · LOW · INFO
    status:         str   # PASS · FAIL · WARN · INFO
    detail:         str
    recommendation: str = ""

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT.get(self.severity, 0)

    @property
    def icon(self) -> str:
        return STATUS_ICON.get(self.status, "?")

    @property
    def color(self) -> str:
        return SEVERITY_COLOR.get(self.severity, "white")


# ── Core scanner ──────────────────────────────────────────────────────────────
class AirSentinel:
    def __init__(self):
        self.net       = NetworkInfo()
        self.findings: List[Finding] = []
        self._lock     = threading.Lock()
        self.start_time = time.monotonic()
        self._airport_bin: Optional[str] = None
        for p in AIRPORT_PATHS:
            if os.path.exists(p):
                self._airport_bin = p
                break

    # ── Helpers ───────────────────────────────────────────────────────────
    def _run(self, cmd: str, timeout: float = 6.0) -> str:
        try:
            r = subprocess.run(
                cmd, shell=True, capture_output=True,
                text=True, timeout=timeout,
            )
            return r.stdout.strip()
        except Exception:
            return ""

    def _add(self, finding: Finding):
        with self._lock:
            self.findings.append(finding)

    # ── Network info gathering ─────────────────────────────────────────────
    def gather_network_info(self) -> bool:
        # WiFi interface name
        hw = self._run("networksetup -listallhardwareports")
        m = re.search(r'Wi-Fi.*?Device:\s+(\w+)', hw, re.DOTALL)
        if m:
            self.net.interface = m.group(1)

        # Must have an IP on the WiFi interface — check this first.
        # (Faster and handles Personal Hotspot / Sequoia edge cases.)
        self.net.ip = self._run(f"ipconfig getifaddr {self.net.interface}")
        if not self.net.ip:
            return False

        # SSID — try three methods in order of speed/reliability
        # 1) networksetup (instant, but reports "not associated" for Personal
        #    Hotspots on macOS 14/15 even when fully connected)
        ssid_out = self._run(
            f"networksetup -getairportnetwork {self.net.interface}"
        )
        sm = re.search(r'Current Wi-Fi Network:\s+(.+)', ssid_out)
        if sm:
            self.net.ssid = sm.group(1).strip()

        # 2) airport binary (Ventura and below) — also gives BSSID, signal, etc.
        if self._airport_bin:
            ap_raw = self._run(f"{self._airport_bin} -I")
            self._parse_airport(ap_raw)
            if not self.net.ssid:
                m2 = re.search(r' SSID:\s+(.+)', ap_raw)
                if m2:
                    self.net.ssid = m2.group(1).strip()

        # 3) system_profiler (universal, covers Sonoma/Sequoia + Personal Hotspot)
        if not self.net.ssid:
            self._parse_system_profiler()

        # 4) scutil fallback — reads kernel network state store directly
        if not self.net.ssid:
            sc = self._run("scutil --nwi")
            # scutil lists active interfaces; if en0 is in there we're connected
            if self.net.interface in sc:
                self.net.ssid = self._ssid_from_scutil() or "Unknown Network"

        if not self.net.ssid:
            return False

        # (IP already fetched above — skip duplicate ipconfig call)

        # Default gateway
        gw = self._run("route -n get default")
        gm = re.search(r'gateway:\s+(\S+)', gw)
        if gm:
            self.net.gateway = gm.group(1)

        # Gateway MAC via ARP
        if self.net.gateway:
            arp = self._run(f"arp -n {self.net.gateway}")
            mm = re.search(
                r'([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})', arp
            )
            if mm:
                self.net.gateway_mac = mm.group(1).lower()

        # DNS servers
        dns_raw = self._run("scutil --dns")
        dns_ips = re.findall(
            r'nameserver\[\d+\]\s*:\s*(\d+\.\d+\.\d+\.\d+)', dns_raw
        )
        self.net.dns_servers = list(dict.fromkeys(dns_ips))

        self.net.connected = bool(self.net.ssid and self.net.ip)
        return self.net.connected

    def _parse_airport(self, raw: str):
        def ap(key: str) -> str:
            m = re.search(rf'{key}:\s+(.+)', raw)
            return m.group(1).strip() if m else ""

        self.net.bssid    = ap("BSSID")
        self.net.security = ap("link auth")
        self.net.channel  = ap("channel")
        try:
            self.net.signal = int(ap("agrCtlRSSI"))
        except ValueError:
            pass
        try:
            self.net.noise = int(ap("agrCtlNoise"))
        except ValueError:
            pass
        try:
            self.net.tx_rate = float(ap("lastTxRate"))
        except ValueError:
            pass

    def _parse_system_profiler(self):
        """Fallback for macOS 14+ (Sonoma/Sequoia) where airport was removed."""
        try:
            raw = self._run(
                "system_profiler SPAirPortDataType -json", timeout=15
            )
            data = json.loads(raw)
            interfaces = (
                data.get("SPAirPortDataType", [{}])[0]
                    .get("spairport_airport_interfaces", [])
            )
            for iface in interfaces:
                nw = iface.get("spairport_current_network_information", {})
                if not nw:
                    continue
                name = nw.get("_name", "")
                # If we already know the SSID, match it; otherwise take any active network
                if self.net.ssid and name.lower() != self.net.ssid.lower():
                    continue
                if name:
                    self.net.ssid = name
                self.net.bssid = nw.get("spairport_network_bssid", self.net.bssid)
                # Normalize system_profiler security key → human-readable
                raw_sec = nw.get("spairport_security_mode", "")
                self.net.security = {
                    "spairport_security_mode_none":            "Open",
                    "spairport_security_mode_wep":             "WEP",
                    "spairport_security_mode_wpa_personal":    "WPA-Personal",
                    "spairport_security_mode_wpa2_personal":   "WPA2-Personal",
                    "spairport_security_mode_wpa3_personal":   "WPA3-Personal",
                    "spairport_security_mode_wpa_enterprise":  "WPA-Enterprise",
                    "spairport_security_mode_wpa2_enterprise": "WPA2-Enterprise",
                    "spairport_security_mode_wpa3_enterprise": "WPA3-Enterprise",
                }.get(raw_sec, raw_sec or self.net.security)
                self.net.channel  = str(nw.get("spairport_network_channel", self.net.channel))
                try:
                    # spairport_network_rssi = signal strength (dBm)
                    # spairport_signal_noise = noise floor (dBm)
                    self.net.signal = int(nw.get("spairport_network_rssi", 0))
                    self.net.noise  = int(nw.get("spairport_signal_noise", -95))
                except (TypeError, ValueError):
                    pass
                break
        except Exception:
            pass

    def _ssid_from_scutil(self) -> str:
        """Read SSID directly from the macOS System Configuration framework."""
        # Works for Personal Hotspot and other edge cases on Sequoia
        out = self._run(
            "scutil <<'EOF'\nopen\nget State:/Network/Interface/"
            + self.net.interface
            + "/AirPort\nd.show\nEOF"
        )
        m = re.search(r'SSID\s*:\s*(.+)', out)
        if m:
            return m.group(1).strip()
        # Also try the global Airport state key
        out2 = self._run(
            "scutil <<'EOF'\nopen\nget State:/Network/Service/Airport\nd.show\nEOF"
        )
        m2 = re.search(r'SSID\s*:\s*(.+)', out2)
        return m2.group(1).strip() if m2 else ""

    # ── Security checks ────────────────────────────────────────────────────
    def check_encryption(self):
        sec = self.net.security.lower()
        if not sec or any(k in sec for k in ("none", "open")):
            self._add(Finding(
                check="Network Encryption",
                severity="CRITICAL", status="FAIL",
                detail="Network is OPEN — all traffic is transmitted unencrypted",
                recommendation="Use a VPN immediately. Do not access any sensitive services.",
            ))
        elif "wep" in sec:
            self._add(Finding(
                check="Network Encryption",
                severity="HIGH", status="FAIL",
                detail=f"WEP encryption ({self.net.security}) is cryptographically broken",
                recommendation="Treat as an open network. Use a VPN for all traffic.",
            ))
        elif "wpa3" in sec:
            self._add(Finding(
                check="Network Encryption",
                severity="INFO", status="PASS",
                detail=f"WPA3 — strongest available WiFi encryption ({self.net.security})",
            ))
        elif any(k in sec for k in ("wpa2-enterprise", "wpa2e", "802.1x")):
            self._add(Finding(
                check="Network Encryption",
                severity="INFO", status="PASS",
                detail=f"WPA2-Enterprise — certificate-based authentication ({self.net.security})",
            ))
        elif any(k in sec for k in ("wpa2", "wpa")):
            self._add(Finding(
                check="Network Encryption",
                severity="MEDIUM", status="WARN",
                detail=(
                    f"WPA2-Personal ({self.net.security}) — shared pre-shared key; "
                    "susceptible to offline dictionary attacks"
                ),
                recommendation="Use a VPN on public WPA2-Personal networks.",
            ))
        else:
            self._add(Finding(
                check="Network Encryption",
                severity="LOW", status="INFO",
                detail=f"Security type: {self.net.security or 'Unknown'}",
            ))

    def check_arp_spoofing(self):
        arp_raw = self._run("arp -a")
        entries: Dict[str, str] = {}
        mac_to_ips: Dict[str, List[str]] = {}

        for line in arp_raw.splitlines():
            m = re.search(
                r'\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+'
                r'([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})',
                line
            )
            if m:
                ip, mac = m.group(1), m.group(2).lower()
                entries[ip] = mac
                mac_to_ips.setdefault(mac, []).append(ip)

        # Duplicate MACs across different IPs
        duplicates = {
            mac: ips for mac, ips in mac_to_ips.items()
            if len(ips) > 1 and mac not in ("ff:ff:ff:ff:ff:ff", "0:0:0:0:0:0")
        }

        # Gateway MAC change from history
        history_mac  = self._history_gateway_mac()
        current_mac  = entries.get(self.net.gateway, "")
        mac_changed  = bool(history_mac and current_mac and history_mac != current_mac)

        if duplicates:
            dup_str = "; ".join(
                f"{mac} → {', '.join(ips)}" for mac, ips in duplicates.items()
            )
            self._add(Finding(
                check="ARP Poisoning",
                severity="CRITICAL", status="FAIL",
                detail=f"Duplicate MACs in ARP table: {dup_str}",
                recommendation=(
                    "Strong indicator of ARP poisoning / MITM attack. "
                    "Disconnect immediately and do not transmit sensitive data."
                ),
            ))
        elif mac_changed:
            self._add(Finding(
                check="ARP Poisoning",
                severity="HIGH", status="WARN",
                detail=(
                    f"Gateway MAC changed since last visit — "
                    f"was {history_mac}, now {current_mac}"
                ),
                recommendation=(
                    "Possible evil-twin AP or router replacement. "
                    "Verify with venue staff before continuing."
                ),
            ))
        else:
            self._add(Finding(
                check="ARP Poisoning",
                severity="INFO", status="PASS",
                detail=f"ARP table clean — {len(entries)} entries, no duplicate MACs",
            ))

    def check_dns_hijacking(self):
        if not self.net.dns_servers:
            self._add(Finding(
                check="DNS Hijacking",
                severity="MEDIUM", status="WARN",
                detail="No DNS servers found — cannot verify DNS integrity",
            ))
            return

        dns_server = self.net.dns_servers[0]
        mismatches: List[str] = []

        for domain in TEST_DOMAINS:
            local_ips  = self._resolve_via(domain, dns_server)
            ref_ips    = self._resolve_via(domain, "8.8.8.8")
            if local_ips and ref_ips:
                if not set(local_ips) & set(ref_ips):
                    mismatches.append(
                        f"{domain}: {local_ips[0]} ≠ {ref_ips[0]}"
                    )

        if len(mismatches) >= 2:
            self._add(Finding(
                check="DNS Hijacking",
                severity="CRITICAL", status="FAIL",
                detail=f"DNS responses differ from trusted resolver: {'; '.join(mismatches)}",
                recommendation=(
                    "DNS hijacking detected. Switch to DNS-over-HTTPS "
                    "(1.1.1.1) or use a VPN."
                ),
            ))
        elif len(mismatches) == 1:
            self._add(Finding(
                check="DNS Hijacking",
                severity="MEDIUM", status="WARN",
                detail=f"One DNS mismatch (may be CDN): {mismatches[0]}",
                recommendation="Monitor for additional anomalies.",
            ))
        else:
            self._add(Finding(
                check="DNS Hijacking",
                severity="INFO", status="PASS",
                detail=f"DNS consistent with trusted resolver (via {dns_server})",
            ))

        # Flagged DNS server check
        for ds in self.net.dns_servers:
            if ds in KNOWN_BAD_DNS:
                self._add(Finding(
                    check="Malicious DNS",
                    severity="HIGH", status="FAIL",
                    detail=f"DNS server {ds} is flagged as potentially malicious",
                    recommendation="Manually set DNS to 1.1.1.1 or 8.8.8.8 in Network Settings.",
                ))

    def _resolve_via(self, domain: str, server: str) -> List[str]:
        out = self._run(
            f"dig +short +timeout=3 +tries=1 @{server} {domain} A",
            timeout=5.0,
        )
        return [l for l in out.splitlines() if re.match(r'\d+\.\d+\.\d+\.\d+$', l)]

    def check_ssl_inspection(self):
        """Detect SSL interception by validating certificate issuers."""
        intercepted: List[str] = []
        checked     = 0
        legit_issuers = {
            "google", "cloudflare", "digicert", "globalsign",
            "let's encrypt", "sectigo", "comodo", "gts", "apple",
            "entrust", "trustwave", "verisign", "geotrust",
        }

        for domain in ["google.com", "cloudflare.com"]:
            # ── Pass 1: verified connection (normal path) ─────────────────
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((domain, 443), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert   = ssock.getpeercert()
                        issuer = dict(x[0] for x in cert.get("issuer", []))
                        org    = issuer.get("organizationName", "").lower()
                        checked += 1
                        if not any(li in org for li in legit_issuers):
                            intercepted.append(
                                f"{domain} (unexpected issuer: "
                                f"{issuer.get('organizationName', 'Unknown')})"
                            )
                continue  # cert verified cleanly — move to next domain
            except ssl.SSLCertVerificationError:
                pass  # verification failed — try to read cert unverified below
            except Exception:
                continue  # connectivity issue — skip this domain

            # ── Pass 2: read cert without verification to inspect issuer ──
            # If the issuer is a known CA the failure is unrelated to MITM
            # (e.g. expired cert, clock skew, missing CA bundle on this Python).
            # Only flag if issuer is unknown — that signals an intercepting proxy.
            try:
                ctx_nv = ssl.create_default_context()
                ctx_nv.check_hostname = False
                ctx_nv.verify_mode    = ssl.CERT_NONE
                with socket.create_connection((domain, 443), timeout=5) as sock:
                    with ctx_nv.wrap_socket(sock, server_hostname=domain) as ssock:
                        raw  = ssock.getpeercert(binary_form=True)
                        cert = ssock.getpeercert()  # may be empty dict without verify
                        # Try to extract org from DER bytes via openssl
                        pem  = ssl.DER_cert_to_PEM_cert(raw)
                        org  = self._cert_org_from_pem(pem).lower()
                        checked += 1
                        if org and not any(li in org for li in legit_issuers):
                            intercepted.append(
                                f"{domain} (intercepting issuer: {org})"
                            )
                        # else: known CA, cert error was benign (Python CA bundle issue)
            except Exception:
                pass  # still can't connect — skip

        if intercepted:
            self._add(Finding(
                check="SSL Interception",
                severity="CRITICAL", status="FAIL",
                detail=f"Suspicious SSL certificate issuer — possible MITM: {'; '.join(intercepted)}",
                recommendation=(
                    "Your HTTPS traffic may be intercepted by a proxy. "
                    "Enable a VPN and avoid entering credentials."
                ),
            ))
        elif checked > 0:
            self._add(Finding(
                check="SSL Interception",
                severity="INFO", status="PASS",
                detail="SSL certificate issuers appear legitimate on tested sites",
            ))
        else:
            self._add(Finding(
                check="SSL Interception",
                severity="LOW", status="INFO",
                detail="SSL check skipped — could not reach test hosts",
            ))

    def _cert_org_from_pem(self, pem: str) -> str:
        """Extract issuer organisation from PEM cert via openssl CLI."""
        try:
            result = subprocess.run(
                ["openssl", "x509", "-noout", "-issuer"],
                input=pem, capture_output=True, text=True, timeout=3,
            )
            m = re.search(r'O\s*=\s*([^,/\n]+)', result.stdout)
            return m.group(1).strip() if m else ""
        except Exception:
            return ""

    def check_captive_portal(self):
        try:
            req = urllib.request.Request(
                CAPTIVE_URL,
                headers={"User-Agent": "CaptiveNetworkSupport/1.0 wispr"},
            )
            resp = urllib.request.urlopen(req, timeout=5)
            body = resp.read().decode("utf-8", errors="ignore")

            if CAPTIVE_MARKER in body:
                self._add(Finding(
                    check="Captive Portal",
                    severity="INFO", status="PASS",
                    detail="No captive portal — direct internet access confirmed",
                ))
            else:
                self._add(Finding(
                    check="Captive Portal",
                    severity="LOW", status="WARN",
                    detail="Captive portal or modified HTTP response detected",
                    recommendation=(
                        "Complete portal authentication. "
                        "Avoid sending credentials over captive portal HTTP pages."
                    ),
                ))
        except urllib.error.URLError:
            self._add(Finding(
                check="Captive Portal",
                severity="MEDIUM", status="WARN",
                detail="Connectivity check blocked — portal or firewall may be intercepting HTTP",
                recommendation="Authenticate via the portal before scanning.",
            ))
        except Exception:
            pass

    def check_gateway_ports(self):
        if not self.net.gateway:
            return

        open_ports: List[Tuple[int, str, str]] = []

        def probe(port: int) -> Optional[Tuple[int, str, str]]:
            try:
                with socket.create_connection((self.net.gateway, port), timeout=0.8):
                    name, sev = GATEWAY_PORTS.get(port, ("Unknown", "MEDIUM"))
                    return (port, name, sev)
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=len(GATEWAY_PORTS)) as ex:
            for result in as_completed(ex.submit(probe, p) for p in GATEWAY_PORTS):
                r = result.result()
                if r:
                    open_ports.append(r)

        if not open_ports:
            self._add(Finding(
                check="Gateway Ports",
                severity="INFO", status="PASS",
                detail=f"No suspicious ports open on gateway {self.net.gateway}",
            ))
            return

        sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
        open_ports.sort(key=lambda x: sev_rank.get(x[2], 99))
        top_sev = open_ports[0][2]
        ports_str = ", ".join(f"{p}/{n}" for p, n, _ in open_ports)

        status = "FAIL" if top_sev == "CRITICAL" else "WARN"
        self._add(Finding(
            check="Gateway Ports",
            severity=top_sev if top_sev in ("CRITICAL", "HIGH") else "MEDIUM",
            status=status,
            detail=f"Open ports on gateway ({self.net.gateway}): {ports_str}",
            recommendation=(
                "Gateway exposes high-risk services. "
                "This router may be misconfigured or compromised."
                if top_sev in ("CRITICAL", "HIGH")
                else "Some management ports are open; avoid sensitive operations."
            ),
        ))

    def check_vpn_status(self):
        ifconfig = self._run("ifconfig")
        # utun0 is always present (loopback tunnel); utun1+ indicates a real VPN
        vpn_ifaces = re.findall(
            r'^(utun[1-9]\d*|ppp\d+|tun\d+|tap\d+):', ifconfig, re.MULTILINE
        )
        proc_running = bool(self._run(
            "pgrep -f 'openvpn|wireguard|vpnc|openconnect|"
            "mullvad|expressvpn|nordvpn|tailscaled' 2>/dev/null"
        ))

        if vpn_ifaces or proc_running:
            label = ", ".join(vpn_ifaces) if vpn_ifaces else "process tunnel"
            self._add(Finding(
                check="VPN Status",
                severity="INFO", status="PASS",
                detail=f"VPN tunnel active ({label})",
            ))
        else:
            self._add(Finding(
                check="VPN Status",
                severity="MEDIUM", status="WARN",
                detail="No VPN detected — network-layer traffic is unencrypted end-to-end",
                recommendation="Activate a VPN before performing any sensitive operations on this network.",
            ))

    def check_firewall(self):
        fw = self._run(
            "/usr/libexec/ApplicationFirewall/socketfilterfw "
            "--getglobalstate 2>/dev/null"
        )
        if "enabled" in fw.lower():
            self._add(Finding(
                check="macOS Firewall",
                severity="INFO", status="PASS",
                detail="macOS Application Firewall is enabled",
            ))
        elif "disabled" in fw.lower():
            self._add(Finding(
                check="macOS Firewall",
                severity="MEDIUM", status="WARN",
                detail="macOS Application Firewall is DISABLED",
                recommendation=(
                    "Enable: System Settings → Network → Firewall → Turn On Firewall"
                ),
            ))
        else:
            self._add(Finding(
                check="macOS Firewall",
                severity="LOW", status="INFO",
                detail="Firewall status undetermined (may require system permissions)",
            ))

    def check_evil_twin(self):
        """Compare BSSID against history for the same SSID."""
        if not HISTORY_FILE.exists():
            self._add(Finding(
                check="Evil Twin Detection",
                severity="INFO", status="INFO",
                detail="First visit — network fingerprint saved for future comparison",
            ))
            return

        try:
            with open(HISTORY_FILE) as f:
                history = json.load(f)
        except Exception:
            return

        # Look for same SSID with a different BSSID in history
        current_key = f"{self.net.ssid}|{self.net.bssid}"
        alt_bssids = [
            k for k in history
            if k.startswith(f"{self.net.ssid}|") and k != current_key
        ]

        if alt_bssids:
            prev_bssid = alt_bssids[0].split("|", 1)[1]
            self._add(Finding(
                check="Evil Twin Detection",
                severity="HIGH", status="WARN",
                detail=(
                    f"SSID '{escape(self.net.ssid)}' was previously seen with BSSID {prev_bssid}. "
                    f"Current BSSID is {self.net.bssid}."
                ),
                recommendation=(
                    "Possible evil-twin access point. "
                    "Verify with venue staff or avoid this network."
                ),
            ))
        else:
            self._add(Finding(
                check="Evil Twin Detection",
                severity="INFO", status="PASS",
                detail=(
                    f"BSSID matches known fingerprint ({self.net.bssid})"
                    if self.net.bssid else "No BSSID history to compare"
                ),
            ))

    def check_signal_anomaly(self):
        if not self.net.signal:
            return
        snr = self.net.signal - self.net.noise

        if self.net.signal > -35:
            self._add(Finding(
                check="Signal Anomaly",
                severity="LOW", status="WARN",
                detail=(
                    f"Unusually strong signal ({self.net.signal} dBm, SNR {snr} dB) — "
                    "possible rogue AP positioned extremely close to this device"
                ),
                recommendation="Verify the physical location of the access point.",
            ))
        else:
            quality = (
                "excellent" if self.net.signal > -60 else
                "good"      if self.net.signal > -70 else
                "fair"      if self.net.signal > -80 else "poor"
            )
            self._add(Finding(
                check="Signal Quality",
                severity="INFO", status="INFO",
                detail=(
                    f"Signal {self.net.signal} dBm / Noise {self.net.noise} dBm / "
                    f"SNR {snr} dB ({quality})"
                ),
            ))

    def check_sharing_exposure(self):
        """Check if macOS Internet Sharing is active (exposes this device as a router)."""
        inet_sharing = self._run(
            "defaults read /Library/Preferences/SystemConfiguration/"
            "com.apple.nat NAT 2>/dev/null | grep 'Enabled = 1'"
        )
        if inet_sharing:
            self._add(Finding(
                check="Internet Sharing",
                severity="MEDIUM", status="WARN",
                detail="macOS Internet Sharing is ENABLED — this device is acting as a hotspot",
                recommendation=(
                    "Disable Internet Sharing on public networks: "
                    "System Settings → General → Sharing → Internet Sharing"
                ),
            ))
        else:
            self._add(Finding(
                check="Internet Sharing",
                severity="INFO", status="PASS",
                detail="Internet Sharing is disabled",
            ))

    # ── History helpers ────────────────────────────────────────────────────
    def _history_gateway_mac(self) -> str:
        if not HISTORY_FILE.exists():
            return ""
        try:
            with open(HISTORY_FILE) as f:
                return (
                    json.load(f)
                    .get(f"{self.net.ssid}|{self.net.bssid}", {})
                    .get("gateway_mac", "")
                )
        except Exception:
            return ""

    def save_history(self):
        try:
            history: dict = {}
            if HISTORY_FILE.exists():
                with open(HISTORY_FILE) as f:
                    history = json.load(f)
            key = f"{self.net.ssid}|{self.net.bssid}"
            history[key] = {
                "ssid":        self.net.ssid,
                "bssid":       self.net.bssid,
                "gateway_ip":  self.net.gateway,
                "gateway_mac": self.net.gateway_mac,
                "dns":         self.net.dns_servers,
                "last_seen":   datetime.now().isoformat(),
            }
            with open(HISTORY_FILE, "w") as f:
                json.dump(history, f, indent=2)
        except Exception:
            pass

    # ── Risk scoring ───────────────────────────────────────────────────────
    def risk_score(self) -> Tuple[int, str]:
        total = sum(
            f.weight for f in self.findings if f.status in ("FAIL", "WARN")
        )
        # Practical ceiling: 2×CRITICAL + 2×HIGH + 2×MEDIUM = 140
        score = min(100, round((total / 140) * 100))

        if score >= 75:
            level = "CRITICAL"
        elif score >= 50:
            level = "HIGH"
        elif score >= 28:
            level = "MODERATE"
        elif score >= 10:
            level = "LOW"
        else:
            level = "SAFE"

        return score, level

    # ── Display ────────────────────────────────────────────────────────────
    def print_banner(self):
        # Two-row block art — fits comfortably in an 80-col terminal
        row1 = "▄▀█ █ █▀█   █▀ █▀▀ █▄ █ ▀█▀ █ █▄ █ █▀▀ █"
        row2 = "█▀█ █ █▀▄   ▄█ ██▄ █ ▀█  █  █ █ ▀█ ██▄ █▄▄"
        art = Text.assemble(
            (row1 + "\n", "bold cyan"),
            (row2 + "\n", "cyan"),
        )
        meta = Text.assemble(
            ("WiFi Security Scanner for macOS", "bold white"),
            ("   ·   v", "dim"),
            (VERSION, "dim cyan"),
        )
        tagline = Text(
            "Expose the invisible threats lurking on every public network",
            style="italic dim white",
        )
        content = Text.assemble(art, "\n", meta, "\n", tagline)
        console.print(
            Panel(
                Align.center(content),
                border_style="bold cyan",
                padding=(1, 4),
            )
        )
        console.print()

    def print_network_summary(self):
        sec  = self.net.security.lower()
        if   "wpa3"       in sec: sec_style = "green"
        elif "enterprise" in sec: sec_style = "green"
        elif "wpa2"       in sec: sec_style = "yellow"
        elif "wpa"        in sec: sec_style = "yellow"
        elif "wep"        in sec: sec_style = "red"
        elif not sec or "open" in sec or "none" in sec: sec_style = "bold red"
        else:                     sec_style = "white"

        # Signal bar
        sig_pct = max(0, min(100, (self.net.signal + 100) * 2)) if self.net.signal else 0
        sig_bar = f"[cyan]{'█' * (sig_pct // 10)}[/cyan][dim]{'░' * (10 - sig_pct // 10)}[/dim]"
        sig_txt = f"{sig_bar} [dim]{self.net.signal} dBm[/dim]"

        tbl = Table(
            title="[bold]Network Profile[/bold]",
            box=box.ROUNDED,
            border_style="blue",
            show_header=False,
            padding=(0, 1),
        )
        tbl.add_column("Key",   style="bold cyan",  width=16)
        tbl.add_column("Value", style="white")

        tbl.add_row("SSID",        f"[bold white]{escape(self.net.ssid)}[/bold white]")
        tbl.add_row("BSSID",       self.net.bssid       or "[dim]N/A[/dim]")
        tbl.add_row("Security",    f"[{sec_style}]{self.net.security or 'Open / Unknown'}[/{sec_style}]")
        tbl.add_row("Channel",     self.net.channel     or "[dim]N/A[/dim]")
        tbl.add_row("Signal",      sig_txt)
        tbl.add_row("Your IP",     self.net.ip          or "[dim]N/A[/dim]")
        tbl.add_row("Gateway",     self.net.gateway     or "[dim]N/A[/dim]")
        tbl.add_row("Gateway MAC", self.net.gateway_mac or "[dim]N/A[/dim]")
        tbl.add_row("DNS",         ", ".join(self.net.dns_servers) or "[dim]N/A[/dim]")

        console.print(tbl)
        console.print()

    def print_findings(self):
        tbl = Table(
            title="[bold]Security Findings[/bold]",
            box=box.ROUNDED,
            border_style="yellow",
            padding=(0, 1),
            show_lines=True,
        )
        tbl.add_column("",         width=3,  no_wrap=True)
        tbl.add_column("Check",    min_width=22, style="bold")
        tbl.add_column("Severity", width=10, no_wrap=True)
        tbl.add_column("Details",  min_width=44)

        sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
        sta_rank = {"FAIL": 0, "WARN": 1, "PASS": 2, "INFO": 3}
        sorted_f = sorted(
            self.findings,
            key=lambda f: (sta_rank.get(f.status, 9), sev_rank.get(f.severity, 9)),
        )

        for f in sorted_f:
            icon_color = {
                "PASS": "green", "FAIL": "red",
                "WARN": "yellow", "INFO": "blue",
            }.get(f.status, "white")

            detail_txt = f.detail
            if f.recommendation:
                detail_txt += f"\n[dim]→ {f.recommendation}[/dim]"

            tbl.add_row(
                f"[{icon_color}]{f.icon}[/{icon_color}]",
                f.check,
                Text(f.severity, style=f.color),
                detail_txt,
            )

        console.print(tbl)
        console.print()

    def print_risk_report(self, score: int, level: str):
        level_color = {
            "SAFE":     "bold green",
            "LOW":      "green",
            "MODERATE": "yellow",
            "HIGH":     "red",
            "CRITICAL": "bold red",
        }.get(level, "white")

        filled   = score // 5
        bar      = (
            f"[{level_color}]{'█' * filled}[/{level_color}]"
            f"[dim]{'░' * (20 - filled)}[/dim]"
        )

        # Issue tally
        counts: Dict[str, int] = {}
        for f in self.findings:
            if f.status in ("FAIL", "WARN"):
                counts[f.severity] = counts.get(f.severity, 0) + 1

        if counts:
            tally = "  ".join(
                f"[{SEVERITY_COLOR.get(s, 'white')}]{counts[s]} {s}[/{SEVERITY_COLOR.get(s, 'white')}]"
                for s in SEVERITY_ORDER if s in counts
            )
        else:
            tally = "[bold green]No issues detected[/bold green]"

        elapsed = time.monotonic() - self.start_time
        ts      = datetime.now().strftime("%Y-%m-%d  %H:%M:%S")

        body = (
            f"\n"
            f"  [dim]Risk Score[/dim]    [{level_color}]{score:>3} / 100[/{level_color}]"
            f"  {bar}  [{level_color}]{level}[/{level_color}]\n\n"
            f"  [dim]Issues[/dim]        {tally}\n\n"
            f"  [dim]Network[/dim]       [bold white]{escape(self.net.ssid)}[/bold white]"
            f"  [dim]{self.net.bssid}[/dim]\n"
            f"  [dim]Scanned[/dim]       [dim]{ts}   ({elapsed:.1f}s)[/dim]\n"
        )

        border = level_color.replace("bold ", "")
        console.print(
            Panel(
                body,
                title=f"[{level_color}]  Security Report  [/{level_color}]",
                border_style=border,
            )
        )

    def _send_notification(self, score: int, level: str):
        """macOS notification for high-risk networks."""
        if level in ("HIGH", "CRITICAL"):
            msg = f"Risk score {score}/100 on '{self.net.ssid}' — {level} risk detected."
            subprocess.run(
                ["osascript", "-e",
                 f'display notification "{msg}" with title "AirSentinel ⚠️" '
                 f'sound name "Basso"'],
                capture_output=True,
            )

    # ── Main execution ────────────────────────────────────────────────────
    def run(self, notify: bool = False):
        self.print_banner()

        # ── Wait for connection (up to 60 s) ──────────────────────────────
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            transient=True, console=console,
        ) as prog:
            task = prog.add_task("Detecting WiFi connection…", total=None)
            connected = False
            for attempt in range(12):
                if self.gather_network_info() and self.net.connected:
                    connected = True
                    break
                if attempt == 0:
                    prog.update(
                        task,
                        description="Waiting for WiFi authentication to complete…",
                    )
                time.sleep(5)

        if not connected:
            console.print(
                Panel(
                    "[red]No active WiFi connection detected.[/red]\n\n"
                    "Connect to a network and re-run AirSentinel.",
                    border_style="red",
                )
            )
            sys.exit(1)

        self.print_network_summary()

        # ── Concurrent security checks ────────────────────────────────────
        checks = [
            ("Encryption",       self.check_encryption),
            ("ARP Poisoning",    self.check_arp_spoofing),
            ("DNS Hijacking",    self.check_dns_hijacking),
            ("SSL Interception", self.check_ssl_inspection),
            ("Captive Portal",   self.check_captive_portal),
            ("Gateway Ports",    self.check_gateway_ports),
            ("VPN Status",       self.check_vpn_status),
            ("Firewall",         self.check_firewall),
            ("Evil Twin",        self.check_evil_twin),
            ("Signal",           self.check_signal_anomaly),
            ("Sharing",          self.check_sharing_exposure),
        ]

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=24),
            TextColumn("[cyan]{task.completed}/{task.total}[/cyan]"),
            TimeElapsedColumn(),
            console=console,
        ) as prog:
            overall   = prog.add_task("[cyan]Running checks…", total=len(checks))
            sub_tasks = {
                name: prog.add_task(f"  [dim]{name}[/dim]", total=1)
                for name, _ in checks
            }

            def run_check(name: str, fn):
                try:
                    fn()
                except Exception as e:
                    self._add(Finding(
                        check=name,
                        severity="LOW", status="INFO",
                        detail=f"Check incomplete: {str(e)[:60]}",
                    ))
                finally:
                    prog.update(sub_tasks[name], completed=1, visible=False)
                    prog.advance(overall)

            with ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(run_check, n, fn) for n, fn in checks]
                for _ in as_completed(futs):
                    pass

        console.print()
        self.save_history()

        # ── Report ────────────────────────────────────────────────────────
        self.print_findings()
        score, level = self.risk_score()
        self.print_risk_report(score, level)

        if notify:
            self._send_notification(score, level)


# ── LaunchAgent helpers ───────────────────────────────────────────────────────
PLIST_ID   = "com.airsentinel.wifiscan"
PLIST_PATH = Path.home() / "Library" / "LaunchAgents" / f"{PLIST_ID}.plist"
LOG_OUT    = Path.home() / "Library" / "Logs" / "airsentinel.log"
LOG_ERR    = Path.home() / "Library" / "Logs" / "airsentinel.err"


def install_launch_agent():
    script = os.path.abspath(__file__)
    PLIST_PATH.parent.mkdir(parents=True, exist_ok=True)

    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
    "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{PLIST_ID}</string>

    <key>ProgramArguments</key>
    <array>
        <string>{sys.executable}</string>
        <string>{script}</string>
        <string>--notify</string>
    </array>

    <!-- Fire whenever resolv.conf changes (= new WiFi association / DHCP lease) -->
    <key>WatchPaths</key>
    <array>
        <string>/var/run/resolv.conf</string>
        <string>/Library/Preferences/SystemConfiguration/com.apple.network.identification.plist</string>
    </array>

    <key>StandardOutPath</key>
    <string>{LOG_OUT}</string>

    <key>StandardErrorPath</key>
    <string>{LOG_ERR}</string>

    <!-- Don't scan at login, only on network changes -->
    <key>RunAtLoad</key>
    <false/>

    <!-- Minimum 60 s between consecutive triggers -->
    <key>ThrottleInterval</key>
    <integer>60</integer>
</dict>
</plist>"""

    PLIST_PATH.write_text(plist)
    subprocess.run(["launchctl", "load", str(PLIST_PATH)], capture_output=True)

    console.print(Panel(
        f"[bold green]✓  AirSentinel LaunchAgent installed![/bold green]\n\n"
        f"AirSentinel will automatically scan each time your WiFi network changes.\n\n"
        f"[dim]Plist : {PLIST_PATH}\n"
        f"Log   : {LOG_OUT}[/dim]",
        title="[bold green] Installation Complete [/bold green]",
        border_style="green",
    ))


def uninstall_launch_agent():
    if PLIST_PATH.exists():
        subprocess.run(["launchctl", "unload", str(PLIST_PATH)], capture_output=True)
        PLIST_PATH.unlink()
        console.print("[bold green]✓  AirSentinel LaunchAgent removed.[/bold green]")
    else:
        console.print("[yellow]LaunchAgent not installed.[/yellow]")


def show_history():
    if not HISTORY_FILE.exists():
        console.print("[yellow]No scan history found.[/yellow]")
        return

    with open(HISTORY_FILE) as f:
        history = json.load(f)

    tbl = Table(
        title="[bold]Network History[/bold]",
        box=box.ROUNDED, border_style="blue",
    )
    tbl.add_column("SSID",     style="bold cyan")
    tbl.add_column("BSSID")
    tbl.add_column("Gateway")
    tbl.add_column("DNS Servers")
    tbl.add_column("Last Seen")

    for data in history.values():
        tbl.add_row(
            escape(data.get("ssid", "")),
            data.get("bssid", ""),
            data.get("gateway_ip", ""),
            ", ".join(data.get("dns", [])),
            data.get("last_seen", "")[:19],
        )

    console.print(tbl)


# ── Entry point ───────────────────────────────────────────────────────────────
def main():
    import argparse

    parser = argparse.ArgumentParser(
        prog="airsentinel",
        description="AirSentinel — WiFi Security Scanner for macOS",
    )
    parser.add_argument(
        "--install",   action="store_true",
        help="Install LaunchAgent (auto-scan on WiFi connect)",
    )
    parser.add_argument(
        "--uninstall", action="store_true",
        help="Remove the LaunchAgent",
    )
    parser.add_argument(
        "--history",   action="store_true",
        help="Show previously scanned networks",
    )
    parser.add_argument(
        "--notify",    action="store_true",
        help="Send macOS notification when risk is HIGH or CRITICAL",
    )
    args = parser.parse_args()

    if args.install:
        install_launch_agent()
    elif args.uninstall:
        uninstall_launch_agent()
    elif args.history:
        show_history()
    else:
        AirSentinel().run(notify=args.notify)


if __name__ == "__main__":
    main()
