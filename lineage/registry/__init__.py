"""Signed A2A v1.0 AgentCard specification and HTTP Agent Directory Service."""

from __future__ import annotations

from typing import Any

from lineage.common.locators import resolve_preferred_card_origins
from lineage.registry.agent_card import (
    AgentCard,
    AgentCardError,
    AgentSkill,
    AgentStatus,
)
from lineage.registry.directory import (
    AgentDirectoryClient,
    AgentDirectoryService,
)

_PLATFORM_EXPORTS = {
    "DEFAULT_PLATFORM_SPIFFE_ID",
    "DEFAULT_PLATFORM_TRUST_DOMAIN",
    "StandaloneDiscoveryPlatform",
    "default_platform_data_dir",
    "load_seeds_file",
    "load_trust_anchors_json",
    "read_native_platform_status",
    "save_seeds_file",
    "save_trust_anchors_json",
    "start_standalone_platform_server",
    "stop_native_platform_daemon",
}

__all__ = [
    "AgentCard",
    "AgentCardError",
    "AgentDirectoryClient",
    "AgentDirectoryService",
    "AgentSkill",
    "AgentStatus",
    "DEFAULT_PLATFORM_SPIFFE_ID",
    "DEFAULT_PLATFORM_TRUST_DOMAIN",
    "StandaloneDiscoveryPlatform",
    "default_platform_data_dir",
    "load_seeds_file",
    "load_trust_anchors_json",
    "read_native_platform_status",
    "resolve_preferred_card_origins",
    "save_seeds_file",
    "save_trust_anchors_json",
    "start_standalone_platform_server",
    "stop_native_platform_daemon",
]


def __getattr__(name: str) -> Any:
    if name in _PLATFORM_EXPORTS:
        from lineage.registry import platform_server

        return getattr(platform_server, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
