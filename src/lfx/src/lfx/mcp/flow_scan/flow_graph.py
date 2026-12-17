"""A read-only view of a flow's graph for the security scan.

It tolerates what saved flows really contain: notes, edges whose handles are only
the ``œ``-quoted strings of older versions, missing or wrongly typed fields, cycles,
and edges that point at nodes that are gone.
"""

from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass
from typing import Any

from lfx.mcp.flow_scan.component_roles import TRIGGER, normalize_component_name, roles_for

TOOLS_FIELD = "tools"
_NOTE_TYPES = {"note", "notenode"}
_MAX_GROUP_DEPTH = 5


@dataclass(frozen=True)
class FlowEdge:
    source: str
    target: str
    field_name: str
    output: str


@dataclass(frozen=True)
class FlowNode:
    id: str
    name: str
    type_name: str
    class_name: str
    template: dict[str, Any]
    tool_mode: bool
    edited: bool
    roles: frozenset[str]
    tool_actions: tuple[dict[str, Any], ...]

    def ref(self) -> dict[str, str]:
        return {"id": self.id, "name": self.name}

    def field(self, name: str) -> dict[str, Any] | None:
        value = self.template.get(name)
        return value if isinstance(value, dict) else None

    def value(self, name: str, default: Any = None) -> Any:
        found = self.field(name)
        return found.get("value", default) if found else default

    @property
    def key(self) -> str:
        return normalize_component_name(self.class_name) or normalize_component_name(self.type_name)

    @property
    def keys(self) -> frozenset[str]:
        """The normalized class name and node type; either can identify the component."""
        return frozenset({normalize_component_name(self.class_name), normalize_component_name(self.type_name)} - {""})


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _handle(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.startswith("{"):
        try:
            parsed = json.loads(raw.replace("œ", '"'))
        except (ValueError, RecursionError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _has_language_model(template: dict[str, Any]) -> bool:
    """A model picker that selects a language model; an embedding model reads and writes no text."""
    return any(
        isinstance(spec, dict) and spec.get("_input_type") == "ModelInput" and spec.get("model_type") != "embedding"
        for spec in template.values()
    )


def _action_names(template: dict[str, Any]) -> list[str]:
    """The enabled actions of a tool-mode node, and the action a service component is set to run."""
    names = [
        str(row.get("name") or "")
        for row in _as_list(_as_dict(template.get("tools_metadata")).get("value"))
        if isinstance(row, dict) and row.get("status") is not False
    ]
    picked = _as_list(_as_dict(template.get("action_button")).get("value"))
    names.extend(str(item.get("name") or "") if isinstance(item, dict) else str(item) for item in picked)
    return names


def _parse_node(raw: Any) -> FlowNode | None:
    if not isinstance(raw, dict) or not raw.get("id"):
        return None
    data = _as_dict(raw.get("data"))
    type_name = str(data.get("type") or "")
    if str(raw.get("type") or "").lower() in _NOTE_TYPES or type_name.lower() in _NOTE_TYPES:
        return None
    inner = _as_dict(data.get("node"))
    template = _as_dict(inner.get("template"))
    class_name = str(_as_dict(inner.get("metadata")).get("component_class_name") or "")
    actions = [
        item for item in _as_list(_as_dict(template.get("tools_metadata")).get("value")) if isinstance(item, dict)
    ]
    return FlowNode(
        id=str(raw["id"]),
        name=str(inner.get("display_name") or type_name or raw["id"]),
        type_name=type_name,
        class_name=class_name,
        template=template,
        tool_mode=bool(inner.get("tool_mode")),
        edited=bool(inner.get("edited")),
        roles=roles_for(
            class_name, type_name, has_model_input=_has_language_model(template), action_names=_action_names(template)
        ),
        tool_actions=tuple(actions),
    )


def _with_grouped(raw_nodes: list[Any], raw_edges: list[Any], depth: int = 0) -> tuple[list[Any], list[Any]]:
    """Add the components and connections saved inside group nodes, which hold a flow of their own."""
    nodes, edges = list(raw_nodes), list(raw_edges)
    if depth >= _MAX_GROUP_DEPTH:
        return nodes, edges
    for raw in raw_nodes:
        inner = _as_dict(_as_dict(_as_dict(_as_dict(raw).get("data")).get("node")).get("flow")).get("data")
        if _as_list(_as_dict(inner).get("nodes")):
            grouped = _with_grouped(
                _as_list(_as_dict(inner).get("nodes")), _as_list(_as_dict(inner).get("edges")), depth + 1
            )
            nodes.extend(grouped[0])
            edges.extend(grouped[1])
    return nodes, edges


class FlowGraph:
    """Nodes, edges and reachability of one flow."""

    def __init__(self, flow: dict[str, Any]) -> None:
        self.flow = _as_dict(flow)
        data = _as_dict(self.flow.get("data"))
        raw_nodes, raw_edges = _with_grouped(_as_list(data.get("nodes")), _as_list(data.get("edges")))
        self.nodes: dict[str, FlowNode] = {}
        for raw in raw_nodes:
            node = _parse_node(raw)
            if node is not None:
                self.nodes[node.id] = node
        self.edges: list[FlowEdge] = []
        self._closures: dict[str, list[FlowNode]] = {}
        self._inbound: dict[str, list[FlowEdge]] = {node_id: [] for node_id in self.nodes}
        self._outbound: dict[str, list[FlowEdge]] = {node_id: [] for node_id in self.nodes}
        for raw in raw_edges:
            if not isinstance(raw, dict):
                continue
            source, target = str(raw.get("source") or ""), str(raw.get("target") or "")
            if source not in self.nodes or target not in self.nodes:
                continue
            data_part = _as_dict(raw.get("data"))
            target_handle = _handle(data_part.get("targetHandle")) or _handle(raw.get("targetHandle"))
            source_handle = _handle(data_part.get("sourceHandle")) or _handle(raw.get("sourceHandle"))
            edge = FlowEdge(
                source=source,
                target=target,
                field_name=str(target_handle.get("fieldName") or ""),
                output=str(source_handle.get("name") or ""),
            )
            self.edges.append(edge)
            self._inbound[target].append(edge)
            self._outbound[source].append(edge)

    @property
    def flow_id(self) -> str:
        return str(self.flow.get("id") or "")

    @property
    def flow_name(self) -> str:
        return str(self.flow.get("name") or "")

    def with_role(self, role: str) -> list[FlowNode]:
        return [node for node in self.nodes.values() if role in node.roles]

    def inbound(self, node_id: str, field_name: str | None = None) -> list[FlowEdge]:
        edges = self._inbound.get(node_id, [])
        return [edge for edge in edges if field_name is None or edge.field_name == field_name]

    def tools_of(self, node_id: str) -> list[FlowNode]:
        return [self.nodes[edge.source] for edge in self.inbound(node_id, TOOLS_FIELD)]

    def tool_closure(self, node_id: str) -> list[FlowNode]:
        """The node's tools, plus the tools of any agent it uses as a tool, at any depth."""
        cached = self._closures.get(node_id)
        if cached is not None:
            return cached
        found: dict[str, FlowNode] = {}
        queue = deque([node_id])
        while queue:
            for tool in self.tools_of(queue.popleft()):
                if tool.id not in found and tool.id != node_id:
                    found[tool.id] = tool
                    queue.append(tool.id)
        self._closures[node_id] = list(found.values())
        return self._closures[node_id]

    def tool_consumers(self, node_id: str) -> list[FlowNode]:
        """The agents that use this node as a tool."""
        return [self.nodes[edge.target] for edge in self._outbound.get(node_id, []) if edge.field_name == TOOLS_FIELD]

    def used_as_tool(self, node_id: str) -> bool:
        return bool(self.tool_consumers(node_id))

    def ancestors(self, node_id: str) -> set[str]:
        """Nodes whose output reaches ``node_id`` as data, not as a tool."""
        return self._walk(node_id, self._inbound, lambda edge: edge.source)

    def descendants(self, node_id: str) -> set[str]:
        """Nodes that receive ``node_id``'s output as data, not as a tool."""
        return self._walk(node_id, self._outbound, lambda edge: edge.target)

    def _walk(self, start: str, index: dict[str, list[FlowEdge]], step: Any) -> set[str]:
        seen: set[str] = set()
        queue = deque([start])
        while queue:
            current = queue.popleft()
            for edge in index.get(current, []):
                if edge.field_name == TOOLS_FIELD:
                    continue
                nxt = step(edge)
                if nxt not in seen and nxt != start:
                    seen.add(nxt)
                    queue.append(nxt)
        return seen

    def exposure(self) -> list[str]:
        """Who besides the owner can send input to this flow."""
        found: list[str] = []
        if str(self.flow.get("access_type") or "").upper() == "PUBLIC":
            found.append("public link")
        triggers = self.with_role(TRIGGER)
        if self.flow.get("webhook") or any("webhook" in node.key for node in triggers):
            found.append("webhook")
        if any("webhook" not in node.key for node in triggers):
            found.append("external event trigger")
        if self.flow.get("mcp_enabled"):
            found.append("MCP tool")
        if self.flow.get("a2a_enabled"):
            found.append("A2A agent")
        return found
