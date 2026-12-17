"""What every rule of the flow scan can read: the graph, who can reach the flow, and the server."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from packaging.version import InvalidVersion, Version

if TYPE_CHECKING:
    from lfx.mcp.flow_scan.flow_graph import FlowGraph


def _parse(text: Any) -> Version | None:
    try:
        return Version(str(text or "").strip().lstrip("v"))
    except InvalidVersion:
        return None


def version_unmapped(text: Any) -> bool:
    """A 0.x version: a langflow-base-only install numbers its releases apart from Langflow's."""
    parsed = _parse(text)
    return parsed is not None and parsed.major == 0


def server_version(text: Any) -> Version | None:
    """The Langflow version a server reports, or ``None`` when it reports none that maps to a Langflow release."""
    parsed = _parse(text)
    return None if parsed is None or parsed.major == 0 else parsed


@dataclass
class ScanContext:
    graph: FlowGraph
    exposure: list[str]
    version: Version | None = None
    config: dict[str, Any] = field(default_factory=dict)

    @property
    def exposed(self) -> bool:
        """Someone other than the flow's owner can send it input."""
        return bool(self.exposure)

    def version_below(self, floor: str) -> bool | None:
        """Whether the server is older than ``floor``; ``None`` when the version is unknown."""
        return None if self.version is None else self.version < Version(floor)
