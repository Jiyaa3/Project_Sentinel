# scanner/network_discovery.py
# Auto-discovers machines running sentinel_agent.py on the LAN
# Scans 192.168.x.x / 10.x.x.x range for port 5001

import socket
import threading
import time
import json
import urllib.request
import urllib.error
import ipaddress

AGENT_PORT   = 5001
AGENT_TIMEOUT= 5.0   # seconds per host (increased for reliability)
SCAN_INTERVAL= 30    # re-scan network every 30s

_lock      = threading.Lock()
_machines  = {}   # ip → machine_info dict
_scanning  = False


def get_local_ip():
    """Get this machine's LAN IP."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_local_network():
    """Return list of IPs to scan based on local IP."""
    local_ip = get_local_ip()
    try:
        # e.g. 192.168.1.5 → scan 192.168.1.0/24
        parts = local_ip.split(".")
        base  = ".".join(parts[:3])
        return [f"{base}.{i}" for i in range(1, 255)]
    except Exception:
        return []


def ping_agent(ip):
    """
    Try to connect to sentinel_agent on ip:5001
    Returns machine info dict or None.
    """
    url = f"http://{ip}:{AGENT_PORT}/ping"
    try:
        req  = urllib.request.Request(url, headers={"User-Agent": "Sentinel/1.0"})
        resp = urllib.request.urlopen(req, timeout=AGENT_TIMEOUT)
        raw  = resp.read().decode()
        data = json.loads(raw)
        data["ip"]        = ip
        data["reachable"] = True
        data["last_seen"] = time.strftime("%H:%M:%S")
        data["_ts"]       = time.time()
        print(f"[NetDiscovery] ✅ Agent found: {ip} — {data.get('hostname','?')}")
        return data
    except Exception as e:
        print(f"[NetDiscovery] ❌ {ip}:{AGENT_PORT} — {e}")
        return None


def fetch_machine_scan(ip):
    """Fetch full scan results from a remote agent."""
    url = f"http://{ip}:{AGENT_PORT}/scan"
    try:
        req  = urllib.request.Request(url, headers={"User-Agent": "Sentinel/1.0"})
        resp = urllib.request.urlopen(req, timeout=5)
        return json.loads(resp.read().decode())
    except Exception as e:
        return {"error": str(e), "entries": [], "processes": [], "files": []}


def _probe_ip(ip):
    """Probe one IP and update _machines if agent found."""
    info = ping_agent(ip)
    if info:
        with _lock:
            _machines[ip] = info
        print(f"[NetDiscovery] Found agent: {ip} — {info.get('hostname','?')} ({info.get('os','?')})")


def _discovery_loop():
    global _scanning
    print("[NetDiscovery] Starting network discovery...")
    while True:
        ips = get_local_network()
        _scanning = True
        threads = []
        for ip in ips:
            t = threading.Thread(target=_probe_ip, args=(ip,), daemon=True)
            threads.append(t)
            t.start()
            # Limit concurrent threads
            if len([x for x in threads if x.is_alive()]) > 30:
                time.sleep(0.1)

        for t in threads:
            t.join(timeout=2)

        _scanning = False
        # Remove stale machines (not seen in last 2 minutes)
        now = time.time()
        with _lock:
            stale = [ip for ip, m in _machines.items()
                     if time.time() - m.get("_ts", now) > 120]
            for ip in stale:
                del _machines[ip]

        time.sleep(SCAN_INTERVAL)


def start_discovery():
    t = threading.Thread(target=_discovery_loop, daemon=True, name="NetDiscovery")
    t.start()
    print(f"[NetDiscovery] 🌐 Scanning LAN for agents on port {AGENT_PORT}...")


def get_machines():
    """Returns dict of all discovered machines."""
    with _lock:
        return dict(_machines)


def get_machine_count():
    with _lock:
        return len(_machines)


def is_scanning():
    return _scanning


def add_manual_machine(ip):
    """Manually add a machine by IP — uses longer timeout than auto-discovery."""
    url = f"http://{ip}:{AGENT_PORT}/ping"
    try:
        req  = urllib.request.Request(url, headers={"User-Agent": "Sentinel/1.0"})
        resp = urllib.request.urlopen(req, timeout=8)  # generous timeout for manual add
        raw  = resp.read().decode()
        info = json.loads(raw)
        info["ip"]        = ip
        info["reachable"] = True
        info["last_seen"] = time.strftime("%H:%M:%S")
        info["_ts"]       = time.time()
        with _lock:
            _machines[ip] = info
        print(f"[NetDiscovery] ✅ Manually added: {ip} — {info.get('hostname','?')}")
        return info
    except Exception as e:
        print(f"[NetDiscovery] ❌ Manual add failed for {ip} — {e}")
        return None


def remove_machine(ip):
    with _lock:
        _machines.pop(ip, None)