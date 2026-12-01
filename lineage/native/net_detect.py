"""Cross-OS native LAN IPv4 detection & DHCP change watcher (macOS, Windows, Linux).

Pure Python stdlib implementation with zero Docker, zero WSL2, and zero bash
dependencies:
- Strictly accepts RFC 1918 private LAN IPv4 addresses (`10/8`, `172.16/12`, `192.168/16`);
- Filters VPN, tunnel, hypervisor, container, and link-local virtual interfaces
  (`utun`, `wireguard`, `tailscale`, `clash`, `vmnet`, `vethernet`, `wsl`, `docker`, etc.);
- Parses macOS `ifconfig`, Linux `ip -4 -o addr show`, and Windows `ipconfig`
  (both English and Simplified Chinese locales via UTF-8/GBK/cp936 fallback);
- Runs a background `NativeIPWatcher` thread so DHCP / Wi-Fi IP switches automatically
  trigger zero-restart `SignedDomainDescriptor` and `AgentCard` re-signing.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import subprocess
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


_VIRTUAL_IFACE_KEYWORDS: Tuple[str, ...] = (
    "utun",
    "tun",
    "tap",
    "wg",
    "wireguard",
    "tailscale",
    "clash",
    "mihomo",
    "sing-box",
    "vmnet",
    "vmware",
    "virtualbox",
    "vbox",
    "vethernet",
    "hyper-v",
    "wsl",
    "docker",
    "br-",
    "veth",
    "cni",
    "flannel",
    "kind",
    "awdl",
    "llw",
    "anpi",
    "bridge",
    "hamachi",
    "zerotier",
    "nordlynx",
    "mullvad",
    "bluetooth",
    "loopback",
    "teredo",
    "isatap",
    "npcap",
    "sangfor",
    "openvpn",
    "wintun",
    "anyconnect",
    "fortinet",
)

_IPV4_RE = re.compile(r"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b")


def is_private_lan_ipv4(ip_str: str) -> bool:
    """Return True iff `ip_str` is a valid RFC 1918 private LAN IPv4 address."""
    raw = str(ip_str or "").strip()
    if not raw:
        return False
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    # Exclude CGNAT 100.64.0.0/10 (Tailscale / carrier NAT)
    if addr in ipaddress.IPv4Network("100.64.0.0/10"):
        return False
    return (
        addr in ipaddress.IPv4Network("10.0.0.0/8")
        or addr in ipaddress.IPv4Network("172.16.0.0/12")
        or addr in ipaddress.IPv4Network("192.168.0.0/16")
    )


def is_virtual_interface_name(name: str) -> bool:
    """Return True if an OS interface/adapter name looks like a VPN or virtual NIC."""
    low = str(name or "").strip().lower()
    if not low or low in ("lo", "lo0"):
        return True
    for kw in _VIRTUAL_IFACE_KEYWORDS:
        if kw in low:
            return True
    return False


def _iface_priority(name: str, has_gateway: bool = False) -> int:
    low = str(name or "").strip().lower()
    base = 20
    if any(k in low for k in ("en0", "wi-fi", "wifi", "wlan", "wlp", "wireless", "无线")):
        base = 10
    elif any(k in low for k in ("en1", "eth0", "enp", "eno", "ethernet", "以太网")):
        base = 12
    elif low.startswith("en") or low.startswith("eth"):
        base = 15
    if has_gateway:
        base = max(1, base - 5)
    return base


def parse_macos_ifconfig(text: str) -> List[Dict[str, Any]]:
    """Parse macOS `ifconfig` output into ranked physical RFC 1918 LAN IPv4 candidates."""
    candidates: List[Dict[str, Any]] = []
    cur_iface = ""
    cur_up = False
    cur_ips: List[str] = []

    def _flush() -> None:
        if not cur_iface or not cur_up or is_virtual_interface_name(cur_iface):
            return
        for ip in cur_ips:
            if is_private_lan_ipv4(ip):
                candidates.append(
                    {
                        "host": ip,
                        "interface": cur_iface,
                        "source": f"macos:{cur_iface}",
                        "priority": _iface_priority(cur_iface),
                    }
                )

    for raw_line in (text or "").splitlines():
        if raw_line and not raw_line[0].isspace() and ":" in raw_line:
            _flush()
            cur_iface = raw_line.split(":", 1)[0].strip()
            cur_up = ("UP" in raw_line) and ("RUNNING" in raw_line)
            cur_ips = []
            continue
        stripped = raw_line.strip()
        if stripped.startswith("inet "):
            parts = stripped.split()
            if len(parts) >= 2:
                cur_ips.append(parts[1])
        elif stripped.startswith("status:"):
            if "inactive" in stripped.lower():
                cur_up = False
    _flush()
    candidates.sort(key=lambda c: (int(c["priority"]), str(c["interface"]), str(c["host"])))
    return candidates


def parse_linux_ip_addr(text: str) -> List[Dict[str, Any]]:
    """Parse Linux `ip -4 -o addr show up scope global` output into ranked LAN candidates."""
    candidates: List[Dict[str, Any]] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        # Format: `2: eth0    inet 192.168.1.50/24 brd ...`
        if len(parts) < 4:
            continue
        iface = parts[1].rstrip(":")
        if is_virtual_interface_name(iface):
            continue
        try:
            inet_idx = parts.index("inet")
        except ValueError:
            continue
        if inet_idx + 1 >= len(parts):
            continue
        ip_str = parts[inet_idx + 1].split("/", 1)[0].strip()
        if is_private_lan_ipv4(ip_str):
            candidates.append(
                {
                    "host": ip_str,
                    "interface": iface,
                    "source": f"linux:{iface}",
                    "priority": _iface_priority(iface),
                }
            )
    candidates.sort(key=lambda c: (int(c["priority"]), str(c["interface"]), str(c["host"])))
    return candidates


def parse_windows_ipconfig(text: str) -> List[Dict[str, Any]]:
    """Parse Windows `ipconfig` / `ipconfig /all` output (English & Simplified Chinese)."""
    candidates: List[Dict[str, Any]] = []
    cur_adapter = ""
    cur_ips: List[str] = []
    cur_has_gw = False
    cur_disconnected = False

    def _flush() -> None:
        if not cur_adapter or cur_disconnected or is_virtual_interface_name(cur_adapter):
            return
        for ip in cur_ips:
            if is_private_lan_ipv4(ip):
                candidates.append(
                    {
                        "host": ip,
                        "interface": cur_adapter,
                        "source": f"windows:{cur_adapter}",
                        "priority": _iface_priority(cur_adapter, has_gateway=cur_has_gw),
                    }
                )

    for raw_line in (text or "").splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue
        if not line[0].isspace() and (line.endswith(":") or line.endswith("：")):
            _flush()
            cur_adapter = line.rstrip(":：").strip()
            cur_ips = []
            cur_has_gw = False
            cur_disconnected = False
            continue
        low = line.lower()
        if "media disconnected" in low or "媒体已断开" in line:
            cur_disconnected = True
            continue
        if (
            "ipv4 address" in low
            or "ipv4 地址" in low
            or "ip address" in low
        ):
            m = _IPV4_RE.search(line)
            if m:
                cur_ips.append(m.group(1))
        elif "default gateway" in low or "默认网关" in line:
            if _IPV4_RE.search(line):
                cur_has_gw = True
    _flush()
    candidates.sort(key=lambda c: (int(c["priority"]), str(c["interface"]), str(c["host"])))
    return candidates


def probe_default_route_ipv4() -> Optional[str]:
    """Use pure stdlib UDP socket routing table lookup (sends zero packets) to find LAN IPv4."""
    for target in (("10.255.255.255", 1), ("192.168.0.1", 1), ("172.16.0.1", 1), ("8.8.8.8", 80)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(target)
            local_ip = sock.getsockname()[0]
            if is_private_lan_ipv4(local_ip):
                return str(local_ip)
        except OSError:
            continue
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return None


def _decode_os_output(raw: bytes) -> str:
    for enc in ("utf-8", "gbk", "cp936", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _detect_os_interface_candidates() -> List[Dict[str, Any]]:
    sys_name = platform.system().lower()
    try:
        if sys_name == "darwin":
            res = subprocess.run(
                ["ifconfig"],
                capture_output=True,
                timeout=3.0,
                check=False,
            )
            if res.returncode == 0 and res.stdout:
                return parse_macos_ifconfig(_decode_os_output(res.stdout))
        elif sys_name == "linux":
            res = subprocess.run(
                ["ip", "-4", "-o", "addr", "show", "up", "scope", "global"],
                capture_output=True,
                timeout=3.0,
                check=False,
            )
            if res.returncode == 0 and res.stdout:
                return parse_linux_ip_addr(_decode_os_output(res.stdout))
        elif sys_name == "windows":
            res = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                timeout=4.0,
                check=False,
            )
            if res.returncode == 0 and res.stdout:
                return parse_windows_ipconfig(_decode_os_output(res.stdout))
    except Exception:
        pass
    return []


def detect_native_lan_ipv4(
    advertise_ip: Optional[str] = None,
    *,
    allow_loopback_fallback: bool = True,
) -> Dict[str, Any]:
    """Detect the host's primary RFC 1918 LAN IPv4 cross-OS (macOS, Windows, Linux)."""
    if advertise_ip and str(advertise_ip).strip():
        clean_ip = str(advertise_ip).strip()
        try:
            addr = ipaddress.IPv4Address(clean_ip)
        except ValueError as exc:
            raise ValueError(f"Invalid --advertise-ip {advertise_ip!r}: expected IPv4") from exc
        return {
            "host": str(addr),
            "source": "explicit:--advertise-ip",
            "interface": "override",
            "is_loopback": addr.is_loopback,
            "candidates": [{"host": str(addr), "source": "explicit:--advertise-ip", "priority": 1}],
        }

    candidates = _detect_os_interface_candidates()
    route_ip = probe_default_route_ipv4()
    if route_ip:
        # Promote the default-route interface candidate if present; otherwise append it
        matched = [c for c in candidates if c["host"] == route_ip]
        if matched:
            for c in matched:
                c["priority"] = 1
        else:
            candidates.append(
                {
                    "host": route_ip,
                    "interface": "default-route",
                    "source": "socket:default-route",
                    "priority": 5,
                }
            )
        candidates.sort(key=lambda c: (int(c["priority"]), str(c.get("interface", "")), str(c["host"])))

    # Deduplicate by host preserving best priority
    dedup: List[Dict[str, Any]] = []
    seen = set()
    for c in candidates:
        if c["host"] not in seen:
            seen.add(c["host"])
            dedup.append(c)

    if dedup:
        top = dedup[0]
        return {
            "host": str(top["host"]),
            "source": str(top["source"]),
            "interface": str(top.get("interface", "")),
            "is_loopback": False,
            "candidates": dedup,
        }

    if allow_loopback_fallback:
        return {
            "host": "127.0.0.1",
            "source": "fallback:loopback",
            "interface": "lo",
            "is_loopback": True,
            "candidates": [],
        }

    raise RuntimeError(
        "No RFC 1918 private LAN IPv4 detected. Connect to a LAN/Wi-Fi network or pass --advertise-ip <IPv4>."
    )


class NativeIPWatcher:
    """Background cross-OS watcher detecting DHCP / Wi-Fi IP changes without restarting processes."""

    def __init__(
        self,
        on_ip_changed: Callable[[str, str], None],
        *,
        initial_ip: str = "",
        advertise_ip: Optional[str] = None,
        interval_sec: float = 3.0,
    ) -> None:
        self._on_ip_changed = on_ip_changed
        self._advertise_ip = advertise_ip
        self._interval_sec = max(0.5, float(interval_sec))
        self._current_ip = str(initial_ip or "").strip()
        self._stop_ev = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    @property
    def current_ip(self) -> str:
        with self._lock:
            return self._current_ip

    def start(self) -> None:
        if self._advertise_ip:
            # Explicit static override — nothing to poll
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_ev.clear()

        def _loop() -> None:
            while not self._stop_ev.wait(self._interval_sec):
                try:
                    info = detect_native_lan_ipv4(allow_loopback_fallback=True)
                    new_ip = str(info["host"])
                    with self._lock:
                        old_ip = self._current_ip
                        if new_ip and new_ip != old_ip:
                            self._current_ip = new_ip
                        else:
                            old_ip = ""
                    if old_ip:
                        self._on_ip_changed(old_ip, new_ip)
                except Exception:
                    pass

        self._thread = threading.Thread(target=_loop, name="lct-native-ip-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_ev.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


__all__ = [
    "NativeIPWatcher",
    "detect_native_lan_ipv4",
    "is_private_lan_ipv4",
    "is_virtual_interface_name",
    "parse_linux_ip_addr",
    "parse_macos_ifconfig",
    "parse_windows_ipconfig",
    "probe_default_route_ipv4",
]
