"""
Device Scanner MCP Server
Detects WiFi networks, Ethernet connections, and USB devices.
Includes WiFi-hop: auto-switches WiFi to device, runs SSH commands, switches back.

All company-specific config is loaded from .env — see .env.example for setup.
"""

import json
import os
import re
import subprocess
import time
from pathlib import Path
from mcp.server.fastmcp import FastMCP

import paramiko

# ---------------------------------------------------------------------------
# Load .env from same directory as this script
# ---------------------------------------------------------------------------
_SCRIPT_DIR = Path(__file__).resolve().parent
_ENV_FILE = _SCRIPT_DIR / ".env"


def _load_env(path: Path) -> None:
    """Minimal .env loader — no external dependency needed."""
    if not path.exists():
        return
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            if not os.environ.get(key):
                os.environ[key] = value


_load_env(_ENV_FILE)


def _env(key: str, default: str = "") -> str:
    return os.environ.get(key, default)


def _env_list(key: str, default: str = "") -> list[str]:
    raw = _env(key, default)
    return [s.strip() for s in raw.split(",") if s.strip()]


def _env_int(key: str, default: int = 0) -> int:
    try:
        return int(_env(key, str(default)))
    except ValueError:
        return default


# ---------------------------------------------------------------------------
# Configuration from .env
# ---------------------------------------------------------------------------
COMPANY_NAME = _env("COMPANY_NAME", "MyCompany")
OFFICE_SSIDS = set(_env_list("OFFICE_SSIDS"))
DEVICE_PREFIXES = tuple(_env_list("DEVICE_PREFIXES"))
DEFAULT_SSH_USER = _env("DEFAULT_SSH_USER", "root")
DEFAULT_SSH_PASSWORD = _env("DEFAULT_SSH_PASSWORD", "")
DEFAULT_DEVICE_IP = _env("DEFAULT_DEVICE_IP", "10.0.0.10")
DEFAULT_SSH_PORT = _env_int("DEFAULT_SSH_PORT", 22)
DEFAULT_CMD_TIMEOUT = _env_int("DEFAULT_CMD_TIMEOUT", 300)
DEFAULT_SCRIPT_TIMEOUT = _env_int("DEFAULT_SCRIPT_TIMEOUT", 300)
WIFI_CONNECT_TIMEOUT = _env_int("WIFI_CONNECT_TIMEOUT", 15)
INTERNET_CHECK_TIMEOUT = _env_int("INTERNET_CHECK_TIMEOUT", 10)


_RESERVED_KEYS = {"DEVICE_PREFIXES"}


def _load_device_profiles() -> dict:
    """Load DEVICE_* entries from env. Format: wifi_ip,eth_ip,usb_ip,user,password"""
    profiles = {}
    for key, value in os.environ.items():
        if key in _RESERVED_KEYS:
            continue
        if key.startswith("DEVICE_") and "," in value:
            name = key[len("DEVICE_"):]
            parts = value.split(",")
            if len(parts) >= 5:
                profiles[name] = {
                    k: v for k, v in {
                        "wifi_ip": parts[0].strip(),
                        "eth_ip": parts[1].strip(),
                        "usb_ip": parts[2].strip(),
                        "user": parts[3].strip(),
                        "password": parts[4].strip(),
                    }.items() if v
                }
    return profiles


DEVICE_PROFILES = _load_device_profiles()

# ---------------------------------------------------------------------------
# Build dynamic MCP instructions from config
# ---------------------------------------------------------------------------
_device_names = ", ".join(sorted(DEVICE_PROFILES.keys())) if DEVICE_PROFILES else "none configured"
_office_names = ", ".join(sorted(OFFICE_SSIDS)[:5]) if OFFICE_SSIDS else "none configured"
_prefix_list = ", ".join(DEVICE_PREFIXES[:6]) if DEVICE_PREFIXES else "none"

mcp = FastMCP(
    "device-scanner",
    instructions=(
        f"Detects WiFi, Ethernet, and USB connections for {COMPANY_NAME} devices. "
        "Can hop WiFi to a device, run SSH commands, and hop back automatically.\n\n"
        "CRITICAL RULES:\n"
        "- To run commands on a device over WiFi, ALWAYS use 'wifi_hop_ssh' or 'wifi_hop_ssh_batch'. "
        "These tools automatically switch WiFi to the device, run commands, and switch BACK to the "
        "office WiFi. Device WiFi has NO internet — staying on it kills Claude's API connection.\n"
        f"- NEVER use 'wifi_switch' to connect to a device SSID ({_prefix_list}...). "
        "Use wifi_hop_ssh instead.\n"
        f"- 'wifi_switch' is ONLY safe for office/internet networks ({_office_names}).\n"
        f"- Known device types: {_device_names}. "
        f"Default WiFi IP: {DEFAULT_DEVICE_IP}."
    ),
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_device_ssid(ssid: str) -> bool:
    return any(ssid.upper().startswith(p.upper()) for p in DEVICE_PREFIXES)


def _detect_device_type(ssid: str) -> str | None:
    ssid_upper = ssid.upper()
    for prefix in DEVICE_PROFILES:
        if ssid_upper.startswith(prefix):
            return prefix
    return None


def _run_cmd(cmd: str, timeout: int = 15) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=True)
        return proc.stdout.strip()
    except subprocess.TimeoutExpired:
        return f"[timeout after {timeout}s]"
    except Exception as e:
        return f"[error: {e}]"


# ---------------------------------------------------------------------------
# WiFi scanning
# ---------------------------------------------------------------------------

def _scan_wifi() -> list[dict]:
    raw = _run_cmd("netsh wlan show networks mode=bssid", timeout=20)
    if raw.startswith("["):
        return [{"error": raw}]
    networks, current = [], {}
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("SSID") and ":" in line and "BSSID" not in line:
            if current:
                networks.append(current)
            current = {"ssid": line.split(":", 1)[1].strip()}
        elif line.startswith("Network type"):
            current["network_type"] = line.split(":", 1)[1].strip()
        elif line.startswith("Authentication"):
            current["authentication"] = line.split(":", 1)[1].strip()
        elif line.startswith("Encryption"):
            current["encryption"] = line.split(":", 1)[1].strip()
        elif line.startswith("BSSID"):
            current["bssid"] = line.split(":", 1)[1].strip()
        elif line.startswith("Signal"):
            current["signal"] = line.split(":", 1)[1].strip()
        elif line.startswith("Radio type"):
            current["radio_type"] = line.split(":", 1)[1].strip()
        elif line.startswith("Band"):
            current["band"] = line.split(":", 1)[1].strip()
        elif line.startswith("Channel") and "Utilization" not in line:
            current["channel"] = line.split(":", 1)[1].strip()
    if current:
        networks.append(current)
    return networks


@mcp.tool()
def scan_wifi() -> str:
    """Scan for available WiFi networks."""
    networks = _scan_wifi()
    if not networks:
        return json.dumps({"wifi_networks": [], "message": "No WiFi networks found"}, indent=2)
    return json.dumps({"wifi_networks": networks, "count": len(networks)}, indent=2)


# ---------------------------------------------------------------------------
# Network adapters
# ---------------------------------------------------------------------------

@mcp.tool()
def scan_network_adapters() -> str:
    """List all network adapters with status, MAC, speed, and IP config."""
    raw = _run_cmd(
        'powershell -NoProfile -Command "'
        'Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, '
        'MacAddress, LinkSpeed, MediaType | ConvertTo-Json"'
    )
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        adapters = [{
            "name": a.get("Name", ""),
            "description": a.get("InterfaceDescription", ""),
            "status": a.get("Status", ""),
            "mac_address": a.get("MacAddress", ""),
            "link_speed": a.get("LinkSpeed", ""),
            "media_type": a.get("MediaType", ""),
        } for a in data]
    except json.JSONDecodeError:
        adapters = [{"error": raw[:200]}]

    raw_ip = _run_cmd(
        'powershell -NoProfile -Command "'
        "Get-NetIPAddress -AddressFamily IPv4 | Where-Object { \\$_.IPAddress -ne '127.0.0.1' } | "
        'Select-Object InterfaceAlias, IPAddress, PrefixLength | ConvertTo-Json"'
    )
    try:
        ip_data = json.loads(raw_ip)
        if isinstance(ip_data, dict):
            ip_data = [ip_data]
        ip_config = [{
            "interface": i.get("InterfaceAlias", ""),
            "ip_address": i.get("IPAddress", ""),
            "prefix_length": i.get("PrefixLength", ""),
        } for i in ip_data]
    except json.JSONDecodeError:
        ip_config = []

    return json.dumps({"network_adapters": adapters, "ip_configuration": ip_config, "count": len(adapters)}, indent=2)


# ---------------------------------------------------------------------------
# USB devices
# ---------------------------------------------------------------------------

@mcp.tool()
def scan_usb_devices() -> str:
    """List all connected USB devices."""
    raw = _run_cmd(
        'powershell -NoProfile -Command "'
        "Get-PnpDevice -Class USB | Where-Object { \\$_.Status -eq 'OK' } | "
        'Select-Object FriendlyName, InstanceId, Status, Manufacturer | ConvertTo-Json"'
    )
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        devices = []
        for d in data:
            iid = d.get("InstanceId", "")
            vid = pid = ""
            m = re.search(r"VID_([0-9A-Fa-f]{4})", iid)
            if m: vid = m.group(1)
            m = re.search(r"PID_([0-9A-Fa-f]{4})", iid)
            if m: pid = m.group(1)
            devices.append({
                "name": d.get("FriendlyName", ""),
                "manufacturer": d.get("Manufacturer", ""),
                "status": d.get("Status", ""),
                "vendor_id": vid, "product_id": pid,
                "instance_id": iid,
            })
    except json.JSONDecodeError:
        devices = [{"error": raw[:200]}]

    return json.dumps({"usb_devices": devices, "count": len(devices)}, indent=2)


# ---------------------------------------------------------------------------
# Combined scan
# ---------------------------------------------------------------------------

@mcp.tool()
def scan_all_connections() -> str:
    """Scan all WiFi, network adapters, and USB devices in one call."""
    return json.dumps({
        "wifi": json.loads(scan_wifi()),
        "network_adapters": json.loads(scan_network_adapters()),
        "usb": json.loads(scan_usb_devices()),
    }, indent=2)


# ---------------------------------------------------------------------------
# WiFi connect/status helpers
# ---------------------------------------------------------------------------

def _get_current_ssid() -> str:
    raw = _run_cmd("netsh wlan show interfaces", timeout=10)
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("SSID") and "BSSID" not in line:
            return line.split(":", 1)[1].strip()
    return ""


def _wifi_connect(ssid: str, timeout_sec: int = 0) -> tuple[bool, str]:
    timeout_sec = timeout_sec or WIFI_CONNECT_TIMEOUT
    result = _run_cmd(f'netsh wlan connect name="{ssid}"', timeout=10)
    if "completed successfully" not in result.lower():
        return False, f"Connect failed: {result}"
    for _ in range(timeout_sec * 2):
        time.sleep(0.5)
        if _get_current_ssid() == ssid:
            time.sleep(1)
            return True, f"Connected to {ssid}"
    return False, f"Timeout connecting to {ssid}"


def _wait_for_internet(timeout_sec: int = 0) -> bool:
    timeout_sec = timeout_sec or INTERNET_CHECK_TIMEOUT
    for _ in range(timeout_sec * 2):
        try:
            proc = subprocess.run(
                ["ping", "-n", "1", "-w", "1000", "8.8.8.8"],
                capture_output=True, timeout=3
            )
            if proc.returncode == 0:
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


# ---------------------------------------------------------------------------
# SSH via paramiko
# ---------------------------------------------------------------------------

def _ssh_exec(host: str, user: str, password: str, commands: list[str],
              per_cmd_timeout: int = 0, port: int = 0) -> list[dict]:
    per_cmd_timeout = per_cmd_timeout or DEFAULT_CMD_TIMEOUT
    port = port or DEFAULT_SSH_PORT
    results = []
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=port, username=user, password=password,
                       timeout=8, allow_agent=False, look_for_keys=False)
        for cmd in commands:
            try:
                stdin, stdout, stderr = client.exec_command(cmd, timeout=per_cmd_timeout)
                exit_code = stdout.channel.recv_exit_status()
                results.append({
                    "command": cmd,
                    "stdout": stdout.read().decode("utf-8", errors="replace").strip(),
                    "stderr": stderr.read().decode("utf-8", errors="replace").strip(),
                    "exit_code": exit_code,
                })
            except Exception as e:
                results.append({"command": cmd, "stdout": "", "stderr": str(e), "exit_code": -1})
    except Exception as e:
        results.append({"command": commands[0] if commands else "", "stdout": "",
                        "stderr": f"SSH connection failed: {e}", "exit_code": -1})
    finally:
        client.close()
    return results


def _ssh_exec_script(host: str, user: str, password: str, script: str,
                     timeout: int = 0, port: int = 0) -> dict:
    timeout = timeout or DEFAULT_SCRIPT_TIMEOUT
    port = port or DEFAULT_SSH_PORT
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=port, username=user, password=password,
                       timeout=8, allow_agent=False, look_for_keys=False)
        stdin, stdout, stderr = client.exec_command("bash -s", timeout=timeout)
        stdin.write(script)
        stdin.channel.shutdown_write()
        exit_code = stdout.channel.recv_exit_status()
        return {
            "stdout": stdout.read().decode("utf-8", errors="replace").strip(),
            "stderr": stderr.read().decode("utf-8", errors="replace").strip(),
            "exit_code": exit_code,
        }
    except Exception as e:
        return {"stdout": "", "stderr": f"SSH failed: {e}", "exit_code": -1}
    finally:
        client.close()


# ---------------------------------------------------------------------------
# WiFi Hop tools
# ---------------------------------------------------------------------------

@mcp.tool()
def wifi_hop_ssh(device_ssid: str, commands: list[str],
                 home_ssid: str = "", device_ip: str = "",
                 ssh_user: str = "", ssh_password: str = "",
                 per_cmd_timeout: int = 0) -> str:
    """
    Hop WiFi to a device, run SSH commands, then hop back to office WiFi.

    1. Remembers current office WiFi
    2. Switches to device WiFi
    3. Runs SSH commands on the device
    4. Switches back to office WiFi
    5. Verifies internet is working

    Args:
        device_ssid: Device WiFi SSID (e.g. "MYDEVICE_ABC123")
        commands: List of shell commands to run on device
        home_ssid: Office WiFi to return to (auto-detected if empty)
        device_ip: Device IP (auto-detected from device type)
        ssh_user: SSH user (auto-detected from device type)
        ssh_password: SSH password (auto-detected from device type)
        per_cmd_timeout: Timeout per command in seconds (default from .env)
    """
    per_cmd_timeout = per_cmd_timeout or DEFAULT_CMD_TIMEOUT
    log = []

    original_ssid = home_ssid or _get_current_ssid()
    if not original_ssid:
        return json.dumps({"error": "Cannot detect current WiFi."}, indent=2)
    log.append(f"Home: {original_ssid}")

    # Auto-detect credentials from device type
    device_type = _detect_device_type(device_ssid)
    if device_type and device_type in DEVICE_PROFILES:
        p = DEVICE_PROFILES[device_type]
        device_ip = device_ip or p.get("wifi_ip", DEFAULT_DEVICE_IP)
        ssh_user = ssh_user or p.get("user", DEFAULT_SSH_USER)
        ssh_password = ssh_password or p.get("password", DEFAULT_SSH_PASSWORD)
    else:
        device_ip = device_ip or DEFAULT_DEVICE_IP
        ssh_user = ssh_user or DEFAULT_SSH_USER
        ssh_password = ssh_password or DEFAULT_SSH_PASSWORD
        if not ssh_password:
            return json.dumps({"error": f"Unknown device '{device_ssid}'. Provide ssh_password."}, indent=2)

    # Switch to device
    t0 = time.time()
    ok, msg = _wifi_connect(device_ssid)
    if not ok:
        _wifi_connect(original_ssid)
        return json.dumps({"error": msg, "log": log, "home_restored": True}, indent=2)
    log.append(f"Device WiFi: {time.time() - t0:.1f}s")

    # Run commands
    t1 = time.time()
    cmd_results = _ssh_exec(device_ip, ssh_user, ssh_password, commands, per_cmd_timeout)
    log.append(f"SSH commands: {time.time() - t1:.1f}s")

    # Switch back
    t2 = time.time()
    ok, msg = _wifi_connect(original_ssid)
    home_restored = ok
    if not ok:
        subprocess.run("netsh wlan disconnect", shell=True, capture_output=True, timeout=5)
        time.sleep(1)
        ok, _ = _wifi_connect(original_ssid)
        home_restored = ok
    log.append(f"Home WiFi: {time.time() - t2:.1f}s")

    if home_restored:
        t3 = time.time()
        inet = _wait_for_internet()
        log.append(f"Internet: {'OK' if inet else 'FAILED'} ({time.time() - t3:.1f}s)")

    log.append(f"Total: {time.time() - t0:.1f}s")

    return json.dumps({
        "device_ssid": device_ssid,
        "device_type": device_type,
        "device_ip": device_ip,
        "home_ssid": original_ssid,
        "home_restored": home_restored,
        "command_results": cmd_results,
        "log": log,
    }, indent=2)


@mcp.tool()
def wifi_hop_ssh_batch(device_ssid: str, script: str,
                       home_ssid: str = "", device_ip: str = "",
                       ssh_user: str = "", ssh_password: str = "",
                       timeout: int = 0) -> str:
    """
    Hop WiFi to a device, run a full bash script, then hop back.

    Args:
        device_ssid: Device WiFi SSID
        script: Full bash script to run on device
        home_ssid: Office WiFi to return to
        device_ip: Device IP
        ssh_user: SSH user
        ssh_password: SSH password
        timeout: Script timeout in seconds (default from .env)
    """
    timeout = timeout or DEFAULT_SCRIPT_TIMEOUT
    log = []

    original_ssid = home_ssid or _get_current_ssid()
    if not original_ssid:
        return json.dumps({"error": "Cannot detect current WiFi."}, indent=2)

    device_type = _detect_device_type(device_ssid)
    if device_type and device_type in DEVICE_PROFILES:
        p = DEVICE_PROFILES[device_type]
        device_ip = device_ip or p.get("wifi_ip", DEFAULT_DEVICE_IP)
        ssh_user = ssh_user or p.get("user", DEFAULT_SSH_USER)
        ssh_password = ssh_password or p.get("password", DEFAULT_SSH_PASSWORD)
    else:
        device_ip = device_ip or DEFAULT_DEVICE_IP
        ssh_user = ssh_user or DEFAULT_SSH_USER
        ssh_password = ssh_password or DEFAULT_SSH_PASSWORD
        if not ssh_password:
            return json.dumps({"error": "Unknown device. Provide ssh_password."}, indent=2)

    t0 = time.time()
    ok, msg = _wifi_connect(device_ssid)
    if not ok:
        _wifi_connect(original_ssid)
        return json.dumps({"error": msg, "home_restored": True}, indent=2)
    log.append(f"Device WiFi: {time.time() - t0:.1f}s")

    t1 = time.time()
    result = _ssh_exec_script(device_ip, ssh_user, ssh_password, script, timeout)
    log.append(f"Script: {time.time() - t1:.1f}s")

    t2 = time.time()
    ok, _ = _wifi_connect(original_ssid)
    if not ok:
        subprocess.run("netsh wlan disconnect", shell=True, capture_output=True, timeout=5)
        time.sleep(1)
        ok, _ = _wifi_connect(original_ssid)
    log.append(f"Home WiFi: {time.time() - t2:.1f}s")

    if ok:
        t3 = time.time()
        inet = _wait_for_internet()
        log.append(f"Internet: {'OK' if inet else 'FAILED'} ({time.time() - t3:.1f}s)")

    log.append(f"Total: {time.time() - t0:.1f}s")

    return json.dumps({
        "device_ssid": device_ssid,
        "device_type": device_type,
        "home_ssid": original_ssid,
        "home_restored": ok,
        "script_result": result,
        "log": log,
    }, indent=2)


@mcp.tool()
def wifi_switch(ssid: str) -> str:
    """
    Switch WiFi to an office/internet network ONLY.
    BLOCKED for device SSIDs — use wifi_hop_ssh instead.
    """
    if _is_device_ssid(ssid):
        return json.dumps({
            "error": f"BLOCKED: '{ssid}' is a device network (no internet). Use wifi_hop_ssh instead.",
            "example": f'wifi_hop_ssh(device_ssid="{ssid}", commands=["ls /tmp"])',
        }, indent=2)

    current = _get_current_ssid()
    ok, msg = _wifi_connect(ssid)
    return json.dumps({"previous_ssid": current, "target_ssid": ssid, "success": ok, "message": msg}, indent=2)


@mcp.tool()
def wifi_status() -> str:
    """Get current WiFi connection status."""
    ssid = _get_current_ssid()
    raw = _run_cmd("netsh wlan show interfaces", timeout=10)
    info = {"connected_ssid": ssid}
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("State"):
            info["state"] = line.split(":", 1)[1].strip()
        elif line.startswith("Band"):
            info["band"] = line.split(":", 1)[1].strip()
        elif line.startswith("Channel"):
            info["channel"] = line.split(":", 1)[1].strip()
        elif line.startswith("Signal"):
            info["signal"] = line.split(":", 1)[1].strip()
        elif line.startswith("Receive rate"):
            info["receive_rate"] = line.split(":", 1)[1].strip()
        elif line.startswith("Transmit rate"):
            info["transmit_rate"] = line.split(":", 1)[1].strip()
    return json.dumps(info, indent=2)


if __name__ == "__main__":
    mcp.run()
