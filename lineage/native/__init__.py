"""Zero-Docker Cross-OS Native LCT Runtime & Interactive Real Pi Agent Console.

Supports macOS, Windows (native PowerShell), and Linux with pure Python 3.11+
and optional native Node.js 22+ (`@mariozechner/pi-agent-core`).
"""

from __future__ import annotations

from lineage.native.console import (
    NativeConsoleServer,
    PlatformConsoleServer,
    scrub_console_payload,
)
from lineage.native.net_detect import (
    NativeIPWatcher,
    detect_native_lan_ipv4,
    is_private_lan_ipv4,
    is_virtual_interface_name,
    parse_linux_ip_addr,
    parse_macos_ifconfig,
    parse_windows_ipconfig,
    probe_default_route_ipv4,
)
from lineage.native.node_runtime import (
    CoAuthApprovalQueue,
    NativeDemoCluster,
    NativeDomainNode,
    NativePiProcess,
    NativeWorkloadTokenVerifier,
    ROLE_METADATA,
    default_native_data_dir,
    load_native_seeds,
    save_native_seeds,
)

__all__ = [
    "CoAuthApprovalQueue",
    "NativeConsoleServer",
    "NativeDemoCluster",
    "NativeDomainNode",
    "NativeIPWatcher",
    "NativePiProcess",
    "NativeWorkloadTokenVerifier",
    "PlatformConsoleServer",
    "ROLE_METADATA",
    "default_native_data_dir",
    "detect_native_lan_ipv4",
    "is_private_lan_ipv4",
    "is_virtual_interface_name",
    "load_native_seeds",
    "parse_linux_ip_addr",
    "parse_macos_ifconfig",
    "parse_windows_ipconfig",
    "probe_default_route_ipv4",
    "save_native_seeds",
    "scrub_console_payload",
]
