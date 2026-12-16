"""
NetMap - visualize your local network.

Run:  python netmap.py            (opens http://127.0.0.1:8765)
      python netmap.py --no-browser --port 9000

Uses nmap when it is installed (best results; run as Administrator for MAC
addresses, vendors and OS detection). Without nmap it falls back to a
built-in ping + ARP sweep with a light TCP port check.

The server only listens on 127.0.0.1.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import ctypes
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import webbrowser
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "1.0.0"
GITHUB_REPO = "NorwinLabs/NorwinNetworkVisualizer"

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"
SCAN_DIR = APP_DIR / "scans"
SCAN_DIR.mkdir(exist_ok=True)

NO_WINDOW = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW

COMMON_PORTS = [21, 22, 23, 53, 80, 139, 443, 445, 515, 548, 554, 631, 1883,
                3389, 5000, 5001, 5353, 7000, 8008, 8009, 8080, 8443, 9100,
                32400, 62078]

PORT_NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http",
              139: "netbios", 443: "https", 445: "smb", 515: "lpd",
              548: "afp", 554: "rtsp", 631: "ipp", 1883: "mqtt",
              3389: "rdp", 5000: "upnp/synology", 5001: "synology-https",
              5353: "mdns", 7000: "airplay", 8008: "chromecast",
              8009: "chromecast", 8080: "http-alt", 8443: "https-alt",
              9100: "printer", 32400: "plex", 62078: "apple-sync"}

# Small built-in OUI table for the fallback scanner (nmap ships its own DB).
OUI = {
    "00:17:88": "Philips Hue", "EC:B5:FA": "Philips Hue", "00:11:32": "Synology",
    "00:08:9B": "QNAP", "24:5E:BE": "QNAP", "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi", "D8:3A:DD": "Raspberry Pi",
    "2C:CF:67": "Raspberry Pi", "24:0A:C4": "Espressif", "30:AE:A4": "Espressif",
    "84:CC:A8": "Espressif", "A4:CF:12": "Espressif", "BC:DD:C2": "Espressif",
    "C8:2B:96": "Espressif", "EC:FA:BC": "Espressif", "48:3F:DA": "Espressif",
    "B8:E9:37": "Sonos", "5C:AA:FD": "Sonos", "94:9F:3E": "Sonos", "48:A6:B8": "Sonos",
    "00:04:20": "Roku", "B0:A7:37": "Roku", "D8:31:34": "Roku", "AC:3A:7A": "Roku",
    "F4:F5:D8": "Google", "54:60:09": "Google", "1C:F2:9A": "Google", "D8:6C:63": "Google",
    "F0:72:EA": "Google", "64:16:66": "Google Nest", "18:B4:30": "Google Nest",
    "44:65:0D": "Amazon", "F0:F0:A4": "Amazon", "68:54:FD": "Amazon", "FC:65:DE": "Amazon",
    "74:C2:46": "Amazon", "B4:7C:9C": "Amazon", "00:FC:8B": "Amazon",
    "00:1F:A7": "Sony", "FC:0F:E6": "Sony", "70:9E:29": "Sony PlayStation",
    "00:D9:D1": "Sony PlayStation", "98:B6:E9": "Nintendo", "7C:BB:8A": "Nintendo",
    "04:03:D6": "Nintendo", "60:45:BD": "Microsoft", "7C:ED:8D": "Microsoft Xbox",
    "C8:3F:26": "Microsoft", "28:16:A8": "Microsoft", "3C:84:6A": "TP-Link",
    "50:C7:BF": "TP-Link", "B0:BE:76": "TP-Link", "98:DA:C4": "TP-Link", "60:A4:B7": "TP-Link",
    "04:D9:F5": "ASUSTek", "2C:FD:A1": "ASUSTek", "AC:22:0B": "ASUSTek", "88:D7:F6": "ASUSTek",
    "24:4B:FE": "ASUSTek", "A8:5E:45": "ASUSTek", "C8:7F:54": "ASUSTek", "FC:34:97": "ASUSTek",
    "00:14:6C": "Netgear", "A0:40:A0": "Netgear", "9C:3D:CF": "Netgear", "B0:7F:B9": "Netgear",
    "74:AC:B9": "Ubiquiti", "24:5A:4C": "Ubiquiti", "F0:9F:C2": "Ubiquiti", "78:8A:20": "Ubiquiti",
    "00:1B:21": "Intel", "3C:A9:F4": "Intel", "A4:C3:F0": "Intel", "8C:8D:28": "Intel",
    "00:E0:4C": "Realtek", "52:54:00": "QEMU/KVM", "00:0C:29": "VMware", "00:50:56": "VMware",
    "08:00:27": "VirtualBox", "00:15:5D": "Microsoft Hyper-V",
    "3C:2E:FF": "Apple", "F0:18:98": "Apple", "A4:83:E7": "Apple", "BC:D0:74": "Apple",
    "AC:BC:32": "Apple", "8C:85:90": "Apple", "DC:A9:04": "Apple", "F4:0F:24": "Apple",
    "00:1E:C2": "Apple", "28:CF:E9": "Apple", "88:66:5A": "Apple", "14:7D:DA": "Apple",
    "00:80:77": "Brother", "30:05:5C": "Brother", "00:1B:A9": "Brother",
    "00:21:5A": "HP", "3C:D9:2B": "HP", "A0:D3:C1": "HP", "10:1F:74": "HP",
    "00:00:48": "Epson", "64:EB:8C": "Epson", "00:1E:8F": "Canon", "18:0C:AC": "Canon",
    "BC:32:5F": "Hikvision", "C0:56:E3": "Hikvision", "3C:EF:8C": "Dahua",
    "EC:71:DB": "Reolink", "2C:AA:8E": "Wyze", "D0:3F:27": "Wyze",
    "8C:85:80": "Samsung", "F8:04:2E": "Samsung", "5C:49:7D": "Samsung", "CC:6E:A4": "Samsung",
    "A8:23:FE": "LG Electronics", "64:BC:0C": "LG Electronics", "C8:08:E9": "LG Electronics", "D8:F1:5B": "Tuya",
    "68:57:2D": "Tuya", "C4:4F:33": "Shelly", "E8:68:E7": "Shelly",
}

# ------------------------------------------------------------------ helpers


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        try:
            return os.geteuid() == 0  # type: ignore[attr-defined]
        except Exception:
            return False


def find_nmap() -> str | None:
    p = shutil.which("nmap")
    if p:
        return p
    for c in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
        if os.path.exists(c):
            return c
    return None


def run(cmd: list[str], timeout: float = 30) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           creationflags=NO_WINDOW, errors="replace")
        return r.stdout
    except Exception:
        return ""


def detect_networks() -> list[dict]:
    """Return local IPv4 networks that have a default gateway (best first)."""
    nets: list[dict] = []
    if os.name == "nt":
        out = run(["ipconfig"])
        adapter, cur = None, {}

        def flush():
            if cur.get("ip") and cur.get("mask"):
                try:
                    iface = ipaddress.IPv4Interface(f"{cur['ip']}/{cur['mask']}")
                    net = iface.network
                    if net.prefixlen < 16:  # never auto-sweep huge ranges
                        net = ipaddress.IPv4Interface(f"{cur['ip']}/24").network
                    nets.append({"adapter": adapter, "ip": cur["ip"],
                                 "cidr": str(net), "gateway": cur.get("gw") or None})
                except ValueError:
                    pass

        for line in out.splitlines():
            if line and not line.startswith(" "):
                flush()
                adapter, cur = line.strip().rstrip(":"), {}
                continue
            m = re.search(r"IPv4 Address[ .]*: ([\d.]+)", line)
            if m:
                cur["ip"] = m.group(1)
            m = re.search(r"Subnet Mask[ .]*: ([\d.]+)", line)
            if m:
                cur["mask"] = m.group(1)
            m = re.search(r"Default Gateway[ .]*:\s*([\d.]+)", line)
            if m:
                cur["gw"] = m.group(1)
            elif cur.pop("gw_pending", False) and "gw" not in cur and re.match(r"^\s+([\d.]+)\s*$", line):
                cur["gw"] = line.strip()
            if "Default Gateway" in line and "gw" not in cur:
                cur["gw_pending"] = True
        flush()
    else:  # minimal Linux/mac support
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            s.close()
            nets.append({"adapter": "default", "ip": ip,
                         "cidr": str(ipaddress.IPv4Interface(f"{ip}/24").network),
                         "gateway": None})
        except Exception:
            pass
    nets = [n for n in nets if not n["ip"].startswith("169.254.")]
    nets.sort(key=lambda n: (n["gateway"] is None,))
    return nets


def arp_table() -> dict[str, str]:
    """ip -> mac (upper, colon separated) from the OS ARP cache."""
    out = run(["arp", "-a"])
    table = {}
    for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", out):
        mac = m.group(2).replace("-", ":").upper()
        if mac == "FF:FF:FF:FF:FF:FF" or mac.startswith("01:00:5E"):
            continue
        table[m.group(1)] = mac
    return table


def local_mac_for(ip: str) -> str | None:
    if os.name != "nt":
        return None
    out = run(["ipconfig", "/all"])
    block_mac = None
    for line in out.splitlines():
        m = re.search(r"Physical Address[ .]*: ([0-9A-Fa-f-]{17})", line)
        if m:
            block_mac = m.group(1).replace("-", ":").upper()
        if re.search(r"IPv4 Address[ .]*: " + re.escape(ip) + r"\b", line):
            return block_mac
    return None


DATA_DIR = APP_DIR / "data"
VENDOR_DB = DATA_DIR / "nmap-mac-prefixes"
VENDOR_DB_URL = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes"
_OUI_DB: dict[str, str] | None = None
_OUI_LOCK = threading.Lock()


def parse_prefix_file(text: str) -> dict[str, str]:
    """Parse nmap-mac-prefixes: '<hex prefix> <vendor>' per line (6, 7 or 9 hex digits)."""
    db = {}
    for line in text.splitlines():
        m = re.match(r"^([0-9A-Fa-f]{6,9})\s+(.+?)\s*$", line)
        if m:
            db[m.group(1).upper()] = m.group(2)
    return db


def nmap_oui() -> dict[str, str]:
    """Vendor DB: nmap's bundled copy, overridden by the newer one downloaded into data/."""
    global _OUI_DB
    with _OUI_LOCK:
        if _OUI_DB is None:
            db: dict[str, str] = {}
            nmap = find_nmap()
            sources = ([Path(nmap).parent / "nmap-mac-prefixes"] if nmap else []) + [VENDOR_DB]
            for f in sources:
                try:
                    db.update(parse_prefix_file(f.read_text(errors="replace")))
                except OSError:
                    pass
            _OUI_DB = db
        return _OUI_DB


def vendor_db_info() -> dict:
    if VENDOR_DB.exists():
        return {"source": "downloaded", "entries": len(nmap_oui()),
                "updated": dt.datetime.fromtimestamp(VENDOR_DB.stat().st_mtime).isoformat(timespec="minutes")}
    return {"source": "nmap" if find_nmap() else "built-in", "entries": len(nmap_oui()) or len(OUI),
            "updated": None}


def update_vendor_db() -> dict:
    """Download the current nmap-mac-prefixes file (plain text; parsed, never executed)."""
    import urllib.request
    global _OUI_DB
    req = urllib.request.Request(VENDOR_DB_URL, headers={"User-Agent": "NetMap"})
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read(8_000_000)
    text = raw.decode("utf-8", errors="replace")
    db = parse_prefix_file(text)
    if len(db) < 20000:
        raise RuntimeError(f"Downloaded file looks wrong ({len(db)} entries); kept the old one.")
    DATA_DIR.mkdir(exist_ok=True)
    tmp = VENDOR_DB.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(VENDOR_DB)
    with _OUI_LOCK:
        _OUI_DB = None
    return vendor_db_info()


def enrich(scan: dict) -> dict:
    """Re-apply vendor lookup + categories (so older scans benefit from a newer vendor DB)."""
    for h in scan.get("hosts", []):
        if h.get("mac") and (not h.get("vendor") or h.get("vendor") == "Randomized MAC"):
            h["vendor"] = mac_vendor(h["mac"]) or h.get("vendor")
        h["category"] = guess_category(h, scan.get("gateway"), scan.get("self_ip"))
    return scan


def mac_vendor(mac: str | None) -> str | None:
    if not mac:
        return None
    v = OUI.get(mac[:8].upper())
    if not v:
        db, hexmac = nmap_oui(), mac.replace(":", "").replace("-", "").upper()
        v = db.get(hexmac[:9]) or db.get(hexmac[:7]) or db.get(hexmac[:6])
    if v:
        return v
    try:
        if int(mac[:2], 16) & 0x02:
            return "Randomized MAC"
    except ValueError:
        pass
    return None


def reverse_dns(ip: str) -> str | None:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return None if name == ip else name
    except Exception:
        return None


def guess_category(d: dict, gateway: str | None, self_ip: str | None) -> str:
    ip = d["ip"]
    if ip == gateway:
        return "router"
    if ip == self_ip:
        return "self"
    vendor = (d.get("vendor") or "").lower()
    host = (d.get("hostname") or "").lower()
    os_name = (d.get("os") or "").lower()
    ports = {p["port"] for p in d.get("ports", [])}
    text = " ".join([vendor, host, os_name])

    def has(*words):
        return any(w in text for w in words)

    if ports & {9100, 631, 515} or has("printer", "brother", "epson", "canon", "laserjet", "officejet"):
        return "printer"
    if 554 in ports or has("hikvision", "dahua", "reolink", "wyze", "camera", "arlo"):
        return "camera"
    if has("synology", "qnap", "nas", "truenas", "unraid") or ports & {5000, 5001} and 22 in ports:
        return "nas"
    if has("playstation", "xbox", "nintendo", "sony interactive"):
        return "console"
    if ports & {8008, 8009, 7000, 32400} or has("roku", "sonos", "chromecast", "appletv",
                                                 "apple tv", "firetv", "shield", "lg electronics", "vizio"):
        return "media"
    if "google" in vendor and not ports:  # Nest thermostats/protects/cams have no Cast ports
        return "iot"
    if has("iphone", "ipad", "android", "galaxy", "pixel", "phone", "randomized mac") or 62078 in ports:
        return "phone"
    if has("espressif", "tuya", "shelly", "ge lighting", "hue", "nest", "amazon", "echo", "tasmota",
           "sonoff", "ecobee", "smartthings", "raspberry", "light", "bulb", "plug",
           "wlan0", "wemo", "kasa", "lifx", "wiz", "govee", "myq", "thermostat", "doorbell"):
        return "iot"
    if ports & {445, 3389, 135, 5357}:  # Windows/SMB services -> a PC, whatever the NIC vendor
        return "computer"
    if has("asus", "netgear", "ubiquiti", "tp-link", "eero", "orbi", "linksys", "access point", "mesh",
           "router", "switch", "unifi"):
        return "network"
    if ports & {445, 139, 3389, 22, 548} or has("windows", "desktop", "laptop", "-pc", "lenovo", "dell", "thinkpad", "macbook", "imac",
                                                  "intel", "realtek", "linux", "vmware", "hyper-v",
                                                  "virtualbox", "qemu", "microsoft"):
        return "computer"
    if has("apple"):
        return "phone"
    return "unknown"


# ------------------------------------------------------------------ scanning


class Scan:
    def __init__(self, target: str, profile: str, net: dict | None):
        self.id = uuid.uuid4().hex[:8]
        self.target = target
        self.profile = profile
        self.net = net or {}
        self.progress = 0.0
        self.phase = "starting"
        self.log: list[str] = []
        self.result: dict | None = None
        self.error: str | None = None
        self.done = False
        self.proc: subprocess.Popen | None = None
        self.cancelled = False

    def say(self, msg: str):
        self.log.append(f"{time.strftime('%H:%M:%S')}  {msg}")
        self.log = self.log[-200:]

    # -------- nmap
    def nmap_args(self, nmap: str, xml_path: str) -> list[str]:
        base = [nmap, "-T4", "--stats-every", "1s", "-oX", xml_path]
        admin = is_admin()
        if self.profile == "quick":
            args = ["-sn"]
        elif self.profile == "standard":
            args = ["-F", "-sV", "--version-light"]
            if admin:
                args += ["-O", "--osscan-limit"]
        else:  # deep
            args = ["--top-ports", "1000", "-sV"]
            if admin:
                args += ["-O", "--osscan-guess"]
            args += ["--script", "nbstat,smb-os-discovery,http-title"]
        if self.profile != "quick":
            args += ["-PE", "-PS22,80,443,445,3389", "-PA80"]
        return base + args + self.target.split()

    def run_nmap(self, nmap: str) -> list[dict]:
        fd, xml_path = tempfile.mkstemp(suffix=".xml", prefix="netmap_")
        os.close(fd)
        cmd = self.nmap_args(nmap, xml_path)
        self.say("$ " + " ".join(Path(c).name if i == 0 else c for i, c in enumerate(cmd)))
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     text=True, errors="replace", creationflags=NO_WINDOW)
        assert self.proc.stdout
        for line in self.proc.stdout:
            line = line.rstrip()
            m = re.search(r"^(.*?) Timing: About ([\d.]+)% done", line)
            if m:
                self.phase = m.group(1).strip()
                self.progress = float(m.group(2))
                continue
            if line and not line.startswith("Stats:"):
                self.say(line)
        self.proc.wait()
        if self.cancelled:
            raise RuntimeError("cancelled")
        try:
            hosts = parse_nmap_xml(xml_path)
        finally:
            try:
                os.remove(xml_path)
            except OSError:
                pass
        return hosts

    # -------- fallback
    def run_fallback(self) -> list[dict]:
        nets = [ipaddress.ip_network(t, strict=False) for t in self.target.split() if "/" in t]
        singles = [t for t in self.target.split() if "/" not in t]
        ips = [str(h) for n in nets for h in n.hosts()] + singles
        if len(ips) > 4096:
            raise RuntimeError("Fallback scanner is limited to 4096 addresses; install nmap for larger ranges.")
        self.say(f"nmap not found - built-in sweep of {len(ips)} addresses (ping + ARP)")
        self.phase = "Ping sweep"
        alive: set[str] = set()
        done = 0

        def ping(ip):
            if os.name == "nt":
                out = run(["ping", "-n", "1", "-w", "600", ip], timeout=5)
                return ip, "TTL=" in out.upper()
            out = run(["ping", "-c", "1", "-W", "1", ip], timeout=5)
            return ip, "ttl=" in out.lower()

        with cf.ThreadPoolExecutor(max_workers=96) as ex:
            for ip, ok in ex.map(ping, ips):
                if self.cancelled:
                    raise RuntimeError("cancelled")
                done += 1
                self.progress = 60 * done / max(1, len(ips))
                if ok:
                    alive.add(ip)
        arp = arp_table()
        wanted = set(ips)
        for ip in arp:
            if ip in wanted:
                alive.add(ip)  # replied to ARP even if ICMP is firewalled
        self.say(f"{len(alive)} hosts responded (ping or ARP)")

        hosts = {ip: {"ip": ip, "mac": arp.get(ip), "vendor": mac_vendor(arp.get(ip)),
                      "hostname": None, "ports": [], "os": None, "status": "up"} for ip in alive}

        self.phase = "Resolving names"
        with cf.ThreadPoolExecutor(max_workers=32) as ex:
            for ip, name in zip(hosts, ex.map(reverse_dns, list(hosts))):
                hosts[ip]["hostname"] = name
        self.progress = 70

        if self.profile != "quick":
            self.phase = "Port check"
            pairs = [(ip, p) for ip in hosts for p in COMMON_PORTS]

            def probe(pair):
                ip, port = pair
                try:
                    with socket.create_connection((ip, port), timeout=0.6):
                        return ip, port, True
                except OSError:
                    return ip, port, False

            n = 0
            with cf.ThreadPoolExecutor(max_workers=128) as ex:
                for ip, port, ok in ex.map(probe, pairs):
                    n += 1
                    self.progress = 70 + 29 * n / max(1, len(pairs))
                    if ok:
                        hosts[ip]["ports"].append({"port": port, "proto": "tcp",
                                                   "service": PORT_NAMES.get(port, ""),
                                                   "product": ""})
        return list(hosts.values())

    # -------- driver
    def run(self):
        started = time.time()
        try:
            nmap = find_nmap()
            hosts = self.run_nmap(nmap) if nmap else self.run_fallback()
            # Fill MACs from ARP cache (nmap can't see them without admin/Npcap).
            arp = arp_table()
            self_ip = self.net.get("ip")
            gw = self.net.get("gateway")
            for h in hosts:
                if not h.get("mac") and h["ip"] in arp:
                    h["mac"] = arp[h["ip"]]
                if not h.get("vendor"):
                    h["vendor"] = mac_vendor(h.get("mac"))
                if h["ip"] == self_ip:
                    h["mac"] = h.get("mac") or local_mac_for(self_ip)
                    h["hostname"] = h.get("hostname") or socket.gethostname()
                    h["vendor"] = h.get("vendor") or mac_vendor(h.get("mac"))
                h["category"] = guess_category(h, gw, self_ip)
                h["ports"].sort(key=lambda p: p["port"])
            hosts.sort(key=lambda h: tuple(int(x) for x in h["ip"].split(".")))

            prev = latest_scan(self.target)
            prev_ips = {h["ip"] for h in prev["hosts"]} if prev else set()
            for h in hosts:
                h["new"] = bool(prev) and h["ip"] not in prev_ips
            gone = [h for h in prev["hosts"] if h["ip"] not in {x["ip"] for x in hosts}] if prev else []

            self.result = {
                "id": self.id,
                "time": dt.datetime.now().isoformat(timespec="seconds"),
                "duration": round(time.time() - started, 1),
                "target": self.target,
                "profile": self.profile,
                "engine": "nmap" if nmap else "builtin",
                "admin": is_admin(),
                "self_ip": self_ip,
                "gateway": gw,
                "hosts": hosts,
                "gone": [{"ip": g["ip"], "hostname": g.get("hostname"),
                          "vendor": g.get("vendor")} for g in gone],
            }
            stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
            (SCAN_DIR / f"{stamp}_{self.id}.json").write_text(json.dumps(self.result, indent=1))
            self.progress = 100
            self.phase = "done"
            self.say(f"Found {len(hosts)} devices in {self.result['duration']}s")
        except Exception as e:  # noqa: BLE001
            self.error = str(e)
            self.say("ERROR: " + str(e))
        finally:
            self.done = True

    def cancel(self):
        self.cancelled = True
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()


def parse_nmap_xml(path: str) -> list[dict]:
    tree = ET.parse(path)
    out = []
    for h in tree.getroot().iter("host"):
        st = h.find("status")
        if st is None or st.get("state") != "up":
            continue
        d = {"ip": None, "mac": None, "vendor": None, "hostname": None,
             "ports": [], "os": None, "status": "up", "scripts": {}}
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                d["ip"] = a.get("addr")
            elif a.get("addrtype") == "mac":
                d["mac"] = (a.get("addr") or "").upper()
                d["vendor"] = a.get("vendor")
        if not d["ip"]:
            continue
        hn = h.find("hostnames/hostname")
        if hn is not None:
            d["hostname"] = hn.get("name")
        for p in h.findall("ports/port"):
            s = p.find("state")
            if s is None or s.get("state") != "open":
                continue
            svc = p.find("service")
            prod = ""
            name = ""
            if svc is not None:
                name = svc.get("name", "")
                prod = " ".join(x for x in (svc.get("product"), svc.get("version"),
                                            svc.get("extrainfo")) if x)
            d["ports"].append({"port": int(p.get("portid")), "proto": p.get("protocol"),
                               "service": name, "product": prod})
        om = h.find("os/osmatch")
        if om is not None:
            d["os"] = f"{om.get('name')} ({om.get('accuracy')}%)"
        for sc in h.findall("hostscript/script") + h.findall("ports/port/script"):
            d["scripts"][sc.get("id")] = (sc.get("output") or "").strip()[:500]
        nb = d["scripts"].get("nbstat", "")
        m = re.search(r"NetBIOS name: ([^,\s]+)", nb)
        if m and not d["hostname"]:
            d["hostname"] = m.group(1)
        out.append(d)
    return out


def list_scans() -> list[dict]:
    items = []
    for f in sorted(SCAN_DIR.glob("*.json"), reverse=True):
        try:
            data = json.loads(f.read_text())
            items.append({"file": f.name, "time": data.get("time"), "target": data.get("target"),
                          "profile": data.get("profile"), "count": len(data.get("hosts", []))})
        except Exception:
            continue
    return items


def latest_scan(target: str) -> dict | None:
    for f in sorted(SCAN_DIR.glob("*.json"), reverse=True):
        try:
            data = json.loads(f.read_text())
            if data.get("target") == target:
                return data
        except Exception:
            continue
    return None


# ------------------------------------------------------------------ self-update

# Only these paths are ever written by an update; scans/ and data/ are never touched.
UPDATE_FILES = {"netmap.py", "README.md", "NetMap.bat", "NetMap (Admin).bat", ".gitignore"}
UPDATE_DIRS = ("static/",)
_UPDATE_CACHE: dict = {"at": 0.0, "info": None}


def _vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) or (0,)


def _github(url: str, limit: int = 1_000_000) -> bytes:
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": f"NetMap/{VERSION}",
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise RuntimeError("download too large")
    return data


def check_update(force: bool = False) -> dict:
    """Compare VERSION with the latest GitHub release (cached for 10 minutes)."""
    if not force and _UPDATE_CACHE["info"] and time.time() - _UPDATE_CACHE["at"] < 600:
        return _UPDATE_CACHE["info"]
    rel = json.loads(_github(f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"))
    tag = rel.get("tag_name") or ""
    asset = next((a for a in rel.get("assets", []) if a.get("name", "").endswith(".zip")), None)
    info = {
        "current": VERSION,
        "latest": tag.lstrip("v"),
        "newer": _vtuple(tag) > _vtuple(VERSION),
        "notes": (rel.get("body") or "")[:3000],
        "url": rel.get("html_url"),
        "published": rel.get("published_at"),
        "download": asset["browser_download_url"] if asset else rel.get("zipball_url"),
    }
    _UPDATE_CACHE.update(at=time.time(), info=info)
    return info


def apply_update() -> dict:
    """Download the latest release zip and replace the app files (keeps scans/ and data/)."""
    import io
    import zipfile
    info = check_update(force=True)
    if not info["newer"]:
        raise RuntimeError(f"Already on the latest version ({VERSION}).")
    zf = zipfile.ZipFile(io.BytesIO(_github(info["download"], limit=20_000_000)))
    names = [n for n in zf.namelist() if not n.endswith("/")]
    tops = {n.split("/", 1)[0] for n in names}
    strip = (tops.pop() + "/") if len(tops) == 1 and all("/" in n for n in names) else ""
    files: dict[str, bytes] = {}
    for n in names:
        rel = n[len(strip):]
        parts = rel.split("/")
        if rel.startswith("/") or ".." in parts or ":" in rel:
            raise RuntimeError(f"Unsafe path in update: {n}")
        if rel in UPDATE_FILES or rel.startswith(UPDATE_DIRS):
            files[rel] = zf.read(n)
    if "netmap.py" not in files or "static/index.html" not in files:
        raise RuntimeError("Release zip is missing netmap.py or static/index.html.")
    compile(files["netmap.py"], "netmap.py", "exec")  # syntax check only, before touching anything

    backup = APP_DIR / ".backup" / VERSION
    for rel, data in files.items():
        dest = APP_DIR / rel
        if dest.exists():
            (backup / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dest, backup / rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(dest.name + ".new")
        tmp.write_bytes(data)
        tmp.replace(dest)
    return {"ok": True, "from": VERSION, "to": info["latest"], "files": sorted(files)}


def restart_soon(delay: float = 0.7):
    """Start a fresh copy of the (updated) app, then exit this one."""
    def go():
        args = [a for a in sys.argv[1:] if a != "--no-browser"] + ["--no-browser"]
        flags = 0
        if os.name == "nt":
            flags = 0x00000010 if sys.stdout and sys.stdout.isatty() else 0x00000008  # NEW_CONSOLE / DETACHED
        subprocess.Popen([sys.executable, str(APP_DIR / "netmap.py"), *args], cwd=str(APP_DIR),
                         creationflags=flags, close_fds=True)
        os._exit(0)
    threading.Timer(delay, go).start()


# ------------------------------------------------------------------ http

STATE: dict = {"scan": None}
LOCK = threading.Lock()
TARGET_RE = re.compile(r"^[0-9A-Za-z.:/,\- ]{1,200}$")


class Handler(BaseHTTPRequestHandler):
    server_version = "NetMap/1.0"

    def log_message(self, *a):  # quiet
        pass

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")  # blocks DNS-rebinding

    def do_GET(self):
        if not self.host_ok():
            return self.send_json({"error": "bad host"}, 403)
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            body = (STATIC_DIR / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/info":
            nmap = find_nmap()
            ver = run([nmap, "--version"]).splitlines()[0] if nmap else None
            self.send_json({"nmap": ver, "admin": is_admin(), "networks": detect_networks(),
                            "hostname": socket.gethostname(), "vendor_db": vendor_db_info(),
                            "version": VERSION, "repo": GITHUB_REPO})
        elif path == "/api/status":
            s: Scan | None = STATE["scan"]
            if not s:
                return self.send_json({"running": False})
            self.send_json({"running": not s.done, "id": s.id, "progress": s.progress,
                            "phase": s.phase, "log": s.log[-40:], "error": s.error,
                            "result": s.result if s.done else None})
        elif path == "/api/update/check":
            try:
                self.send_json(check_update(force="force=1" in self.path))
            except Exception as e:  # noqa: BLE001
                self.send_json({"current": VERSION, "error": f"Update check failed: {e}"}, 502)
        elif path == "/api/history":
            self.send_json(list_scans())
        elif path.startswith("/api/scan/"):
            name = Path(path.rsplit("/", 1)[1]).name
            f = SCAN_DIR / name
            if not name.endswith(".json") or not f.exists():
                return self.send_json({"error": "not found"}, 404)
            self.send_json(enrich(json.loads(f.read_text())))
        else:
            self.send_json({"error": "not found"}, 404)

    def do_POST(self):
        if not self.host_ok():
            return self.send_json({"error": "bad host"}, 403)
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            body = {}
        if self.path == "/api/scan":
            target = (body.get("target") or "").strip().replace(",", " ")
            profile = body.get("profile") if body.get("profile") in ("quick", "standard", "deep") else "quick"
            if not TARGET_RE.match(target) or any(t.startswith("-") for t in target.split()):
                return self.send_json({"error": "Invalid target. Use e.g. 192.168.1.0/24"}, 400)
            with LOCK:
                cur = STATE["scan"]
                if cur and not cur.done:
                    return self.send_json({"error": "A scan is already running"}, 409)
                net = next((n for n in detect_networks() if n["cidr"] in target), None) \
                    or (detect_networks() or [None])[0]
                s = Scan(target, profile, net)
                STATE["scan"] = s
                threading.Thread(target=s.run, daemon=True).start()
            self.send_json({"id": s.id})
        elif self.path == "/api/update-vendors":
            try:
                self.send_json(update_vendor_db())
            except Exception as e:  # noqa: BLE001
                self.send_json({"error": f"Update failed: {e}"}, 502)
        elif self.path == "/api/update/apply":
            s = STATE["scan"]
            if s and not s.done:
                return self.send_json({"error": "Wait for the running scan to finish."}, 409)
            try:
                result = apply_update()
            except Exception as e:  # noqa: BLE001
                return self.send_json({"error": f"Update failed: {e}"}, 502)
            self.send_json(result)
            restart_soon()
        elif self.path == "/api/cancel":
            s = STATE["scan"]
            if s and not s.done:
                s.cancel()
            self.send_json({"ok": True})
        else:
            self.send_json({"error": "not found"}, 404)


def main():
    ap = argparse.ArgumentParser(description="NetMap - visualize your network")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    for attempt in range(30):  # after a self-update the old process may still hold the port briefly
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
            break
        except OSError:
            if attempt == 29:
                raise
            time.sleep(0.5)
    url = f"http://127.0.0.1:{args.port}/"
    nmap = find_nmap()
    print(f"NetMap v{VERSION} running at {url}")
    print(f"  nmap: {nmap or 'not found (using built-in scanner)'}   admin: {is_admin()}")
    print("  Ctrl+C to stop")
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
